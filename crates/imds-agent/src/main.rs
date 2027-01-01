//! `cd-imds` serves 169.254.169.254:80 to containers from inside the engine VM. It holds no credentials: every request
//! goes to Container Desktop, which decides what to answer from the caller's address. The app starts it and talks to it
//! over stdin and stdout; when stdin closes, it takes its firewall rules back and ends.
//!
//! * To the app, one JSON object per line: `{"ready":true}` or `{"error":"..."}` first, then the requests.
//! * From the app, one answer per line: `<id> <status> <body>`.
//!
//! Standard library only, in this one file.

use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PORT: u16 = 17254;
const ADDRESS: &str = "169.254.169.254";
const TABLE: &str = "cd_imds";
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 128;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

type Pending = Arc<Mutex<HashMap<u64, Sender<(u16, String)>>>>;

#[derive(Debug, Default, PartialEq)]
struct Request {
    method: String,
    path: String,
    query: String,
    metadata: String,
    forwarded: bool,
    content_length: usize,
}

fn parse_head(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    if method.is_empty() || !target.starts_with('/') || !version.starts_with("HTTP/1.") {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut request = Request { method: method.into(), path: path.into(), query: query.into(), ..Default::default() };
    for line in lines.take_while(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("metadata") {
            request.metadata = value.into();
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            request.forwarded = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            request.content_length = value.parse().ok()?;
        }
    }
    Some(request)
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn request_line(id: u64, ip: &str, r: &Request) -> String {
    format!(
        "{{\"id\":{id},\"ip\":{},\"method\":{},\"path\":{},\"query\":{},\"metadata\":{},\"forwarded\":{}}}",
        json_string(ip),
        json_string(&r.method),
        json_string(&r.path),
        json_string(&r.query),
        json_string(&r.metadata),
        r.forwarded
    )
}

fn parse_answer(line: &str) -> Option<(u64, u16, &str)> {
    let mut parts = line.splitn(3, ' ');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?))
}

fn response(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn error_body(error: &str, description: &str) -> String {
    format!("{{\"error\":{},\"error_description\":{}}}", json_string(error), json_string(description))
}

/// Reads the request head and drops a body, so that closing the connection does not reset it.
fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let started = Instant::now();
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if data.len() > MAX_HEAD || started.elapsed() > Duration::from_secs(30) {
            return None;
        }
        let n = stream.read(&mut chunk).ok().filter(|&n| n > 0)?;
        data.extend_from_slice(&chunk[..n]);
    };
    let request = parse_head(std::str::from_utf8(&data[..end]).ok()?)?;
    let missing = request.content_length.min(MAX_BODY).saturating_sub(data.len() - end);
    std::io::copy(&mut stream.take(missing as u64), &mut std::io::sink()).ok()?;
    Some(request)
}

/// Writes a line to the app. Without the app there is nothing left to serve.
fn send(line: &str) {
    let written = {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}").and_then(|_| out.flush())
    };
    if written.is_err() {
        stop(0);
    }
}

fn serve(mut stream: TcpStream, id: u64, pending: &Pending) {
    let Ok(peer) = stream.peer_addr() else { return };
    let (status, body) = match read_request(&mut stream) {
        None => (400, error_body("invalid_request", "Malformed request")),
        Some(request) => {
            let (sender, answer) = channel();
            pending.lock().unwrap().insert(id, sender);
            send(&request_line(id, &peer.ip().to_canonical().to_string(), &request));
            let answer = answer.recv_timeout(ANSWER_TIMEOUT);
            pending.lock().unwrap().remove(&id);
            answer.unwrap_or_else(|_| (500, error_body("unknown", "Container Desktop did not answer")))
        }
    };
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.write_all(response(status, &body).as_bytes());
}

fn accept(listener: TcpListener, pending: Pending) {
    let open = Arc::new(AtomicUsize::new(0));
    let ids = AtomicU64::new(1);
    for stream in listener.incoming() {
        // Out of file descriptors, for instance: wait instead of spinning.
        let Ok(mut stream) = stream else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = stream.write_all(response(503, &error_body("unavailable", "Too many requests")).as_bytes());
            continue;
        }
        open.fetch_add(1, Ordering::SeqCst);
        let (id, pending, done) = (ids.fetch_add(1, Ordering::Relaxed), pending.clone(), open.clone());
        let spawned = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || {
            serve(stream, id, &pending);
            done.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            open.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

// ----- firewall -----

fn run(program: &str, args: &[&str], input: &str) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{program}: {e}");
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).map_err(failed)?;
    }
    let out = child.wait_with_output().map_err(failed)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// The Debian VM on macOS has only nftables, the Alpine distribution on Windows only iptables.
fn has_nft() -> bool {
    run("nft", &["--version"], "").is_ok()
}

fn nft_rules() -> String {
    format!(
        "table ip {TABLE} {{
    chain prerouting {{
        type nat hook prerouting priority -110; policy accept;
        ip daddr {ADDRESS} tcp dport 80 redirect to :{PORT}
    }}
    chain input {{
        type filter hook input priority 0; policy accept;
        tcp dport {PORT} ct status dnat accept
        tcp dport {PORT} drop
    }}
}}
"
    )
}

/// Each rule as table, chain and match. Each is inserted at the top, so the accept ends up above the drop.
fn iptables_rules() -> [(&'static str, &'static str, String); 3] {
    [
        ("nat", "PREROUTING", format!("-d {ADDRESS}/32 -p tcp --dport 80 -j REDIRECT --to-ports {PORT}")),
        ("filter", "INPUT", format!("-p tcp --dport {PORT} -j DROP")),
        ("filter", "INPUT", format!("-p tcp --dport {PORT} -m conntrack --ctstate DNAT -j ACCEPT")),
    ]
}

fn iptables(table: &str, action: &str, chain: &str, rule: &str) -> Result<(), String> {
    let mut args = vec!["-w", "-t", table, action, chain];
    args.extend(rule.split(' '));
    run("iptables", &args, "")
}

fn remove_rules() {
    if has_nft() {
        let _ = run("nft", &["-f", "-"], &format!("add table ip {TABLE}\ndelete table ip {TABLE}\n"));
        return;
    }
    for (table, chain, rule) in iptables_rules() {
        // Also the copies that a killed run left behind.
        for _ in 0..16 {
            if iptables(table, "-D", chain, &rule).is_err() {
                break;
            }
        }
    }
}

fn add_rules() -> Result<(), String> {
    remove_rules();
    if has_nft() {
        return run("nft", &["-f", "-"], &nft_rules());
    }
    for (table, chain, rule) in iptables_rules() {
        iptables(table, "-I", chain, &rule).inspect_err(|_| remove_rules())?;
    }
    Ok(())
}

fn stop(code: i32) -> ! {
    remove_rules();
    std::process::exit(code)
}

fn main() {
    // The port first: a second agent must fail before it touches the rules of the first.
    let listener = TcpListener::bind(("0.0.0.0", PORT))
        .map_err(|e| format!("port {PORT}: {e}"))
        .and_then(|listener| add_rules().map(|_| listener));
    let listener = match listener {
        Ok(listener) => listener,
        Err(e) => {
            println!("{{\"error\":{}}}", json_string(&e));
            std::process::exit(1);
        }
    };
    let pending = Pending::default();
    let accepting = pending.clone();
    std::thread::spawn(move || accept(listener, accepting));
    send("{\"ready\":true}");
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Some((id, status, body)) = parse_answer(&line) else { continue };
        if let Some(sender) = pending.lock().unwrap().get(&id) {
            let _ = sender.send((status, body.to_string()));
        }
    }
    stop(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_app_needs_from_a_request() {
        let r = parse_head("GET /metadata/identity/oauth2/token?resource=a HTTP/1.1\r\nHost: x\r\nMETADATA: true\r\nX-Forwarded-For: 1\r\n\r\n").unwrap();
        assert_eq!((r.path.as_str(), r.query.as_str()), ("/metadata/identity/oauth2/token", "resource=a"));
        assert_eq!((r.metadata.as_str(), r.forwarded), ("true", true));
        assert!(parse_head("GET http://elsewhere/ HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_head("nonsense\r\n\r\n").is_none());
    }

    #[test]
    fn lines_to_and_from_the_app() {
        let r = Request { method: "GET".into(), path: "/a\"\\\u{1}".into(), ..Default::default() };
        assert!(request_line(7, "172.17.0.2", &r).contains(r#""path":"/a\"\\\u0001""#));
        assert_eq!(parse_answer(r#"7 400 {"error":"a b"}"#), Some((7, 400, r#"{"error":"a b"}"#)));
        assert_eq!(parse_answer("7 x"), None);
    }
}

//! Providers: programs the host runs to fetch a secret, and the contract they keep.
//!
//! A provider is never a shell line and never something the sandbox can reach. The host starts the program, with
//! standard input closed and no window, reads at most 16 KiB from its standard output, and stops it after ten
//! seconds. What the program writes to standard error is dropped, so a secret in a log line is not kept either.
//!
//! The program prints the secret and a newline (`format: text`), or a JSON document (`format: json`):
//!
//! ```json
//! {"version": 1, "token": "...", "expiresIn": 3600}
//! {"version": 1, "headers": {"X-Api-Key": "..."}, "expiresAt": "2027-03-01T12:00:00Z"}
//! {"version": 1, "error": "login_required", "hint": "run `acme login`"}
//! ```
//!
//! `expiresAt` (RFC 3339) and `expiresIn` (seconds) say how long the secret works; without either, the provider's
//! `ttl` decides. A program that fails says why with `error` and `hint` and a non-zero exit.
use cdsbx_spec::credential::{check_header_name, check_header_value, Format};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fmt,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime},
};
use zeroize::Zeroizing;

/// The most a program may print.
pub const MAX_OUTPUT: usize = 16 * 1024;
/// How long a program may take.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest secret or header value taken from a program.
const MAX_SECRET: usize = 8 * 1024;
const MAX_HEADERS: usize = 8;

/// What a program returned.
#[derive(Clone)]
pub struct Fetched {
    pub token: Option<Zeroizing<String>>,
    /// Headers the program asked for, name and value.
    pub headers: Vec<(String, Zeroizing<String>)>,
    /// When the secret stops working, if the program said.
    pub expires: Option<SystemTime>,
}

/// Why a program gave no secret. The text is safe to show and to log: it never holds output of the program other than
/// its own `hint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The program is not installed, or not where a name can find it.
    Missing(String),
    /// It exited with an error, and maybe said what to do.
    Failed { code: Option<i32>, hint: Option<String> },
    /// It ran, but what it printed is not a secret.
    Unusable(String),
    Timeout,
    /// It could not be started.
    Start(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(program) => write!(f, "`{program}` is not installed or not on the PATH"),
            Self::Failed { code: Some(code), hint } => {
                write!(f, "the program exited with code {code}")?;
                match hint {
                    Some(hint) => write!(f, ": {hint}"),
                    None => Ok(()),
                }
            }
            Self::Failed { code: None, hint: Some(hint) } => write!(f, "the program reported an error: {hint}"),
            Self::Failed { code: None, hint: None } => f.write_str("the program was stopped"),
            Self::Unusable(why) => f.write_str(why),
            Self::Timeout => write!(f, "the program did not answer within {} seconds", TIMEOUT.as_secs()),
            Self::Start(why) => write!(f, "the program could not be started: {why}"),
        }
    }
}

impl std::error::Error for Failure {}

fn unusable(why: &str) -> Failure {
    Failure::Unusable(why.to_owned())
}

/// Find a program without a shell and without the current folder: an absolute path, or a bare name on the PATH.
pub fn find(program: &str) -> Option<PathBuf> {
    let path = Path::new(program);
    if path.is_absolute() {
        return candidates(path.parent()?, path.file_name()?.to_str()?).into_iter().find(|c| usable(c));
    }
    if program.contains(['/', '\\']) {
        return None;
    }
    let dirs = std::env::var_os("PATH")?;
    std::env::split_paths(&dirs)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| candidates(&dir, program))
        .find(|c| usable(c))
}

#[cfg(windows)]
fn candidates(dir: &Path, name: &str) -> Vec<PathBuf> {
    // Only programs: a `.cmd` or `.bat` file would be run by the command interpreter, which reads arguments as commands.
    match Path::new(name).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("exe" | "com") => vec![dir.join(name)],
        Some(_) => Vec::new(),
        None => vec![dir.join(format!("{name}.exe")), dir.join(format!("{name}.com"))],
    }
}

#[cfg(not(windows))]
fn candidates(dir: &Path, name: &str) -> Vec<PathBuf> {
    vec![dir.join(name)]
}

#[cfg(windows)]
fn usable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(not(windows))]
fn usable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(windows)]
mod job {
    use std::{os::windows::io::AsRawHandle, process::Child, ptr};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::JobObjects::{AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject},
    };

    /// The program and what it started, so a timeout stops all of it.
    pub struct Job(HANDLE);

    impl Job {
        pub fn adopt(child: &Child) -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(ptr::null(), ptr::null());
                if job.is_null() {
                    return None;
                }
                if AssignProcessToJobObject(job, child.as_raw_handle()) == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub fn terminate(&self) {
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(not(windows))]
mod job {
    use std::process::Child;

    /// Only the program itself can be stopped here.
    pub struct Job;

    impl Job {
        pub fn adopt(_: &Child) -> Option<Self> {
            None
        }

        pub fn terminate(&self) {}
    }
}

fn stop(child: &mut Child, job: Option<&job::Job>) {
    if let Some(job) = job {
        job.terminate();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Run a program and give its exit status and what it printed.
fn exec(command: &[String], timeout: Duration) -> Result<(ExitStatus, Zeroizing<Vec<u8>>), Failure> {
    let name = command.first().ok_or_else(|| unusable("there is no program to run"))?;
    let program = find(name).ok_or_else(|| Failure::Missing(name.clone()))?;
    let mut process = Command::new(program);
    process
        .args(&command[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        process.creation_flags(0x0800_0000);
    }
    let mut child = process.spawn().map_err(|e| Failure::Start(e.kind().to_string()))?;
    let job = job::Job::adopt(&child);
    let stdout = child.stdout.take().ok_or_else(|| unusable("the program has no output"))?;
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Zeroizing::new(Vec::new());
        let read = stdout.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut out);
        let _ = send.send(read.map(|_| out));
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                stop(&mut child, job.as_ref());
                return Err(Failure::Timeout);
            }
            Err(e) => return Err(Failure::Start(e.kind().to_string())),
        }
    };
    // A program that started another one can leave the pipe open after it has exited: wait a moment, not forever.
    let out = receive
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| Failure::Timeout)?
        .map_err(|e| Failure::Start(e.kind().to_string()))?;
    if out.len() > MAX_OUTPUT {
        return Err(Failure::Unusable(format!(
            "the program printed more than {} KiB; a provider prints a token",
            MAX_OUTPUT / 1024
        )));
    }
    Ok((status, out))
}

/// Ask a program for a secret.
pub fn fetch(command: &[String], format: Format, timeout: Duration) -> Result<Fetched, Failure> {
    let (status, out) = exec(command, timeout)?;
    if !status.success() {
        let hint = (format == Format::Json).then(|| structured_error(&out)).flatten();
        return Err(Failure::Failed {
            code: status.code(),
            hint,
        });
    }
    match format {
        Format::Text => text(&out),
        Format::Json => json(&out),
    }
}

/// Ask a readiness program, such as `gh auth status`: only its exit code counts.
pub fn check(command: &[String], timeout: Duration) -> Result<(), Failure> {
    let (status, _) = exec(command, timeout)?;
    if status.success() {
        Ok(())
    } else {
        Err(Failure::Failed {
            code: status.code(),
            hint: None,
        })
    }
}

fn secret(text: &str, what: &str) -> Result<(), Failure> {
    if text.is_empty() {
        return Err(Failure::Unusable(format!("{what} is empty")));
    }
    if text.len() > MAX_SECRET || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Failure::Unusable(format!(
            "{what} is not a token: expected one word of printable characters without spaces"
        )));
    }
    Ok(())
}

fn text(out: &[u8]) -> Result<Fetched, Failure> {
    let text = std::str::from_utf8(out).map_err(|_| unusable("the program printed something that is not text"))?;
    let token = text.trim();
    if token.is_empty() {
        return Err(unusable("the program printed nothing"));
    }
    secret(token, "what the program printed")?;
    Ok(Fetched {
        token: Some(Zeroizing::new(token.to_owned())),
        headers: Vec::new(),
        expires: None,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    version: Option<u32>,
    token: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    expires_at: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    hint: Option<String>,
}

/// What a failing program said about it: its `hint`, or the `error` code, kept to printable text.
fn structured_error(out: &[u8]) -> Option<String> {
    let document: Document = serde_json::from_slice(out).ok()?;
    let error = document.error.as_ref()?;
    let printable = |text: &str| -> String { text.chars().filter(|c| (' '..='~').contains(c)).take(200).collect::<String>().trim().to_owned() };
    let hint = document.hint.as_deref().map(printable).filter(|h| !h.is_empty());
    hint.or_else(|| Some(printable(error)).filter(|e| !e.is_empty()))
}

fn json(out: &[u8]) -> Result<Fetched, Failure> {
    let mut document: Document = serde_json::from_slice(out).map_err(|_| unusable("the program printed JSON that is not a credential"))?;
    if document.version.is_some_and(|v| v != 1) {
        return Err(unusable("the program speaks a version of the contract that this cdsbx does not know"));
    }
    if document.error.is_some() {
        return Err(Failure::Failed {
            code: None,
            hint: structured_error(out),
        });
    }
    let token = document.token.take().map(Zeroizing::new);
    if let Some(token) = &token {
        secret(token, "the token")?;
    }
    let mut headers = Vec::new();
    for (name, value) in document.headers.take().unwrap_or_default() {
        let value = Zeroizing::new(value);
        check_header_name(&name).map_err(Failure::Unusable)?;
        check_header_value(&value).map_err(Failure::Unusable)?;
        headers.push((name, value));
    }
    if headers.len() > MAX_HEADERS {
        return Err(Failure::Unusable(format!("at most {MAX_HEADERS} headers")));
    }
    if token.is_none() && headers.is_empty() {
        return Err(unusable("the program gave neither a token nor headers"));
    }
    let now = SystemTime::now();
    let mut expires = document.expires_in.map(|s| now + Duration::from_secs(s.min(10 * 365 * 86400)));
    if let Some(at) = &document.expires_at {
        let at = time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
            .map_err(|_| unusable("`expiresAt` is not an RFC 3339 time such as 2027-03-01T12:00:00Z"))?;
        let at = match u64::try_from(at.unix_timestamp()) {
            Ok(seconds) => SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            Err(_) => SystemTime::UNIX_EPOCH,
        };
        expires = Some(expires.map_or(at, |e| e.min(at)));
    }
    Ok(Fetched { token, headers, expires })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command that prints `output`, with a shell that exists where the tests run.
    fn script(body: &str) -> Vec<String> {
        let words: &[&str] = if cfg!(windows) {
            &["powershell", "-NoProfile", "-NonInteractive", "-Command"]
        } else {
            &["sh", "-c"]
        };
        words.iter().map(|w| (*w).to_owned()).chain([body.to_owned()]).collect()
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn text_is_one_word_and_a_newline() {
        let fetched = text(b"abc123\r\n").unwrap();
        assert_eq!(fetched.token.as_deref().map(String::as_str), Some("abc123"));
        assert!(fetched.headers.is_empty() && fetched.expires.is_none());
        for (out, needle) in [
            (&b"two words\n"[..], "not a token"),
            (b"line\nbreak\n", "not a token"),
            (b"  \n", "nothing"),
            (b"\xff\xfe", "not text"),
        ] {
            let failure = text(out).err().unwrap();
            assert!(failure.to_string().contains(needle), "{out:?}: {failure}");
        }
    }

    #[test]
    fn json_brings_headers_expiry_and_errors() {
        let fetched = json(br#"{"version":1,"token":"t0k","expiresIn":3600}"#).unwrap();
        assert_eq!(fetched.token.as_deref().map(String::as_str), Some("t0k"));
        let left = fetched.expires.unwrap().duration_since(SystemTime::now()).unwrap();
        assert!((3500..=3600).contains(&left.as_secs()), "{left:?}");
        let fetched = json(br#"{"headers":{"X-Api-Key":"k"},"expiresAt":"2999-01-01T00:00:00Z"}"#).unwrap();
        assert_eq!(fetched.headers.len(), 1);
        assert_eq!((fetched.headers[0].0.as_str(), fetched.headers[0].1.as_str()), ("X-Api-Key", "k"));
        // The earlier of the two wins.
        let fetched = json(br#"{"token":"t","expiresIn":60,"expiresAt":"2999-01-01T00:00:00Z"}"#).unwrap();
        assert!(fetched.expires.unwrap() < SystemTime::now() + Duration::from_secs(61));
        for (out, needle) in [
            (&br#"{"error":"login_required","hint":"run acme login"}"#[..], "run acme login"),
            (br#"{"error":"login_required"}"#, "login_required"),
            (br#"{"version":2,"token":"t"}"#, "version"),
            (br#"{"version":1}"#, "neither"),
            (br#"{"headers":{"Host":"x"}}"#, "sets `Host` itself"),
            (br#"{"headers":{"X-A":"line\nbreak"}}"#, "printable"),
            (br#"{"token":"a b"}"#, "not a token"),
            (br#"{"token":"t","expiresAt":"tomorrow"}"#, "RFC 3339"),
            (b"nope", "not a credential"),
        ] {
            let failure = json(out).err().unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(out)));
            assert!(failure.to_string().contains(needle), "{}: {failure}", String::from_utf8_lossy(out));
        }
    }

    #[test]
    fn a_running_program_gives_its_output_and_its_exit_code() {
        let fetched = fetch(&script("echo abc123"), Format::Text, LONG).unwrap();
        assert_eq!(fetched.token.as_deref().map(String::as_str), Some("abc123"));
        let failure = fetch(&script("exit 3"), Format::Text, LONG).err().unwrap();
        assert_eq!(failure, Failure::Failed { code: Some(3), hint: None });
        assert!(failure.to_string().contains("code 3"));
        assert!(check(&script("exit 0"), LONG).is_ok());
    }

    #[test]
    fn a_failing_program_can_say_what_to_do_and_nothing_else_leaks() {
        let body = r#"echo '{"error":"login_required","hint":"run acme login","token":"leak"}'; exit 4"#;
        let failure = fetch(&script(body), Format::Json, LONG).err().unwrap();
        assert_eq!(
            failure,
            Failure::Failed {
                code: Some(4),
                hint: Some("run acme login".into())
            }
        );
        // A text program's words are never repeated, even when it fails.
        let text = fetch(&script("echo leak; exit 1"), Format::Text, LONG).err().unwrap().to_string();
        assert!(!text.contains("leak"), "{text}");
    }

    #[test]
    fn a_program_that_never_answers_is_stopped() {
        let body = if cfg!(windows) { "Start-Sleep 60" } else { "sleep 60" };
        let started = Instant::now();
        assert_eq!(fetch(&script(body), Format::Text, Duration::from_millis(1500)).err(), Some(Failure::Timeout));
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn too_much_output_is_refused() {
        let body = if cfg!(windows) { "echo ('a' * 20000)" } else { "head -c 20000 /dev/zero | tr '\\0' a" };
        let failure = fetch(&script(body), Format::Text, LONG).err().unwrap();
        assert!(failure.to_string().contains("more than 16 KiB"), "{failure}");
    }

    #[test]
    fn a_program_is_found_by_name_and_never_in_the_current_folder() {
        assert!(find(if cfg!(windows) { "cmd" } else { "sh" }).is_some());
        assert!(find("no-such-program-cdsbx").is_none());
        assert!(find("./sh").is_none() && find("..\\cmd").is_none());
        assert_eq!(
            fetch(&["no-such-program-cdsbx".to_owned()], Format::Text, LONG).err(),
            Some(Failure::Missing("no-such-program-cdsbx".into()))
        );
        if cfg!(windows) {
            assert!(find("build.cmd").is_none() && find("x.bat").is_none());
        }
    }
}

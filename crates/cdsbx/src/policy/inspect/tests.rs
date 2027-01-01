use super::*;
use crate::credentials::{Present, Presented, Refusal, Request};
use std::{
    io::{self, Cursor, Read, Write},
    sync::Mutex,
};
use zeroize::Zeroizing;

pub(super) fn rule(options: &str) -> Result<BrokerRule> {
    Ok(BrokerRule {
        action: Action::Allow,
        protocol: Some(BrokerProtocol::Https),
        domains: vec!["api.example.test".into()],
        inspection: Some(serde_yaml::from_str(options)?),
        ..Default::default()
    })
}

/// Credentials for tests: `copilot` is presented as a bearer when there is a secret, anything else is not defined.
pub(super) struct Vault {
    secret: Option<&'static str>,
    asked: Mutex<Vec<String>>,
    rejected: Mutex<Vec<String>>,
}

impl Vault {
    pub(super) fn with(secret: &'static str) -> Self {
        Self {
            secret: Some(secret),
            asked: Mutex::default(),
            rejected: Mutex::default(),
        }
    }

    pub(super) fn empty() -> Self {
        Self {
            secret: None,
            asked: Mutex::default(),
            rejected: Mutex::default(),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Present for Vault {
    fn present(&self, credential: &str, request: &Request<'_>) -> Result<Presented, Refusal> {
        self.asked.lock().unwrap().push(format!("{credential} {request}"));
        match (credential, self.secret) {
            ("copilot", Some(secret)) => Ok(Presented {
                headers: vec![("Authorization".into(), Zeroizing::new(format!("Bearer {secret}")))],
            }),
            ("copilot", None) => Err(Refusal::Missing {
                name: credential.into(),
                how: "run `cdsbx credential set copilot`".into(),
            }),
            _ => Err(Refusal::Unknown(credential.into())),
        }
    }

    fn reject(&self, credential: &str) -> bool {
        self.rejected.lock().unwrap().push(credential.to_owned());
        true
    }
}

#[test]
fn authority_requires_explicit_exact_https_opt_in() -> Result<()> {
    let mut r = rule("{}")?;
    r.domains[0] = "*.example.test".into();
    assert!(validate(&r).is_err());
    r.domains[0] = "api.example.test".into();
    r.protocol = Some(BrokerProtocol::Http);
    assert!(validate(&r).is_err());
    r.inspection = None;
    assert!(Authority::new(&[r])?.is_none());
    Ok(())
}

#[test]
fn inject_names_a_credential_and_nothing_else() -> Result<()> {
    let mut r = rule("inject: {credential: copilot}")?;
    assert_eq!(
        r.inspection.as_ref().unwrap().inject,
        Some(Inject {
            credential: "copilot".into()
        })
    );
    validate(&r)?;
    for bad in [
        "{bearer: copilot}",
        "{bearer: 'cdsbx:copilot'}",
        "{header: Authorization, credential: copilot}",
        "{credential: copilot, secret: forbidden}",
        "{header: Authorization}",
        "{}",
    ] {
        assert!(rule(&format!("inject: {bad}")).is_err(), "{bad}");
    }
    let long = "a".repeat(49);
    for name in ["", "Copilot", "-a", "a-", "a b", "a_b", "cdsbx:copilot", long.as_str()] {
        assert!(validate(&rule(&format!("inject: {{credential: '{name}'}}"))?).is_err(), "{name:?}");
    }
    // One credential serves several names, methods and paths; each request is checked against its scopes.
    r.domains = vec!["api.example.test".into(), "uploads.example.test".into()];
    r.methods = vec!["GET".into(), "POST".into()];
    r.paths = vec!["/repos/*/*/issues/**".into(), "/user".into()];
    validate(&r)?;
    simulate(&r, "GET", "/user")?;
    simulate(&r, "POST", "/repos/a/b/issues/7/comments?page=2")?;
    for (method, target) in [("DELETE", "/user"), ("GET", "/users"), ("GET", "/repos/a/issues"), ("GET", "/user/")] {
        assert!(simulate(&r, method, target).is_err(), "{method} {target}");
    }
    let mut other = r.clone();
    other.ports = vec![crate::policy::Ports::one(8443)];
    assert!(validate(&other).is_err());
    other.ports.clear();
    other.private = true;
    assert!(validate(&other).is_err());
    let mut git = rule("{inject: {credential: copilot}, git: {repositories: [a/b.git], operations: [fetch]}}")?;
    git.methods = vec!["GET".into()];
    let error = format!("{:#}", validate(&git).unwrap_err());
    assert!(error.contains("no git"), "{error}");
    Ok(())
}

#[test]
fn a_credential_is_added_by_the_host_and_never_taken_from_the_guest() -> Result<()> {
    let mut r = rule("inject: {credential: copilot}")?;
    r.methods = vec!["POST".into()];
    r.paths = vec!["/v1/**".into()];
    validate(&r)?;
    let vault = Vault::with("s3cret");
    let request = "POST /v1/chat?x=1 HTTP/1.1\r\nHost: api.example.test\r\nAccept: application/json\r\nContent-Type: text/plain\r\nUser-Agent: agent/1\r\nX-Other: no\r\nContent-Length: 2\r\n\r\nhi";
    let mut upstream = Origin {
        input: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        sent: vec![],
    };
    transfer::exchange(
        &r,
        &r.domains[0],
        443,
        &mut Cursor::new(request.as_bytes().to_vec()),
        &|_, _| Ok(()),
        &vault,
        || Ok(&mut upstream),
    )?;
    let sent = String::from_utf8(upstream.sent)?;
    assert!(sent.starts_with("POST /v1/chat?x=1 HTTP/1.1\r\nHost: api.example.test\r\n"), "{sent}");
    for header in ["accept: application/json", "content-type: text/plain", "user-agent: agent/1", "Authorization: Bearer s3cret"] {
        assert!(sent.contains(&format!("\r\n{header}\r\n")), "{header} in {sent}");
    }
    assert!(!sent.contains("X-Other") && sent.ends_with("Content-Length: 2\r\n\r\nhi"), "{sent}");
    assert_eq!(vault.asked(), ["copilot POST https://api.example.test/v1/chat"]);

    // A guest that brings its own credentials is refused before the host asks for one.
    for header in ["Authorization: unwanted", "Proxy-Authorization: unwanted", "Cookie: a=b"] {
        let vault = Vault::with("s3cret");
        let request = format!("POST /v1/chat HTTP/1.1\r\nHost: api.example.test\r\n{header}\r\nContent-Length: 0\r\n\r\n");
        assert!(transfer::exchange::<Origin<'_>>(
            &r,
            &r.domains[0],
            443,
            &mut Cursor::new(request.into_bytes()),
            &|_, _| Ok(()),
            &vault,
            || panic!("guest credential accepted")
        )
        .is_err());
        assert!(vault.asked().is_empty(), "{header}");
    }
    Ok(())
}

#[test]
fn a_credential_that_cannot_be_had_costs_no_connection_and_tells_the_guest_why() -> Result<()> {
    let named = |name: &str| -> Result<BrokerRule> {
        let mut r = rule(&format!("inject: {{credential: {name}}}"))?;
        r.paths = vec!["/v1/**".into()];
        Ok(r)
    };
    let request = "GET /v1/chat HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\n\r\n";
    for (r, vault, status, text) in [
        (named("copilot")?, Vault::empty(), "502 Bad Gateway", "credential `copilot` has no secret"),
        (named("other")?, Vault::with("s3cret-value"), "403 Forbidden", "credential `other` is not defined"),
    ] {
        let mut guest = Cursor::new(request.as_bytes().to_vec());
        let error = transfer::exchange::<Origin<'_>>(&r, &r.domains[0], 443, &mut guest, &|_, _| Ok(()), &vault, || {
            panic!("no upstream connection for a credential that cannot be had")
        })
        .unwrap_err();
        assert!(error.downcast_ref::<Refusal>().is_some(), "{error:#}");
        let told = String::from_utf8(guest.into_inner()[request.len()..].to_vec())?;
        assert!(told.starts_with(&format!("HTTP/1.1 {status}\r\n")) && told.contains(text), "{told}");
        assert!(!told.contains("s3cret-value") && told.ends_with('\n'), "{told}");
    }
    Ok(())
}

#[test]
fn a_refused_credential_is_asked_for_again_next_time() -> Result<()> {
    let mut r = rule("inject: {credential: copilot}")?;
    r.paths = vec!["/**".into()];
    let vault = Vault::with("old");
    let request = "GET / HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\n\r\n";
    for (reply, rejected) in [("401 Unauthorized", 1), ("200 OK", 1), ("403 Forbidden", 1)] {
        let mut upstream = Origin {
            input: format!("HTTP/1.1 {reply}\r\nContent-Length: 0\r\n\r\n").leak().as_bytes(),
            sent: vec![],
        };
        transfer::exchange(&r, &r.domains[0], 443, &mut Cursor::new(request.as_bytes().to_vec()), &|_, _| Ok(()), &vault, || Ok(&mut upstream))?;
        assert_eq!(vault.rejected.lock().unwrap().len(), rejected, "{reply}");
    }
    Ok(())
}

#[test]
fn escaped_paths_reach_the_host_in_canonical_form() -> Result<()> {
    let mut r = rule("{}")?;
    r.paths = vec!["/v1/**".into()];
    validate(&r)?;
    for (target, sent) in [("/v1/my%20file?x=%2F", "/v1/my%20file?x=%2F"), ("/v1/%41%2d", "/v1/A-"), ("/v1", "/v1")] {
        let request = format!("GET {target} HTTP/1.1\r\nHost: api.example.test\r\nContent-Length: 0\r\n\r\n");
        let mut upstream = Origin {
            input: b"HTTP/1.1 204 No Content\r\n\r\n",
            sent: vec![],
        };
        transfer::exchange(&r, &r.domains[0], 443, &mut Cursor::new(request.into_bytes()), &|_, _| Ok(()), &Vault::empty(), || Ok(&mut upstream))?;
        let sent_text = String::from_utf8(upstream.sent)?;
        assert!(sent_text.starts_with(&format!("GET {sent} HTTP/1.1\r\n")), "{target}: {sent_text}");
    }
    for bad in ["/v1/a%2Fb", "/v1/%2e%2E/x", "/v1/a%00", "/v2/x", "/v1//x"] {
        assert!(simulate(&r, "GET", bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn git_routes_check_both_discovery_and_rpc() -> Result<()> {
    let mut r = rule("git: {repositories: [team/project.git], operations: [fetch]}")?;
    validate(&r)?;
    let info = "/team/project.git/info/refs?service=git-upload-pack";
    let fetch = "/team/project.git/git-upload-pack";
    let push = "/team/project.git/git-receive-pack";
    simulate(&r, "GET", info)?;
    simulate(&r, "POST", fetch)?;
    assert!(check_route(
        &r,
        "POST",
        fetch,
        Some("application/x-git-receive-pack-request")
    )
    .is_err());
    assert!(simulate(&r, "POST", push).is_err());
    assert!(simulate(
        &r,
        "GET",
        "/team/project.git/info/refs?service=git-receive-pack"
    )
    .is_err());
    assert!(simulate(&r, "GET", &format!("{info}&more")).is_err());
    assert!(simulate(&r, "POST", "/team/other.git/git-upload-pack").is_err());
    assert!(simulate(&r, "POST", "/team/project.git/../git-upload-pack").is_err());
    r.inspection
        .as_mut()
        .unwrap()
        .git
        .as_mut()
        .unwrap()
        .operations = vec![Operation::Push];
    simulate(&r, "POST", push)?;
    assert!(simulate(&r, "POST", fetch).is_err());
    Ok(())
}

struct Origin<'a> {
    input: &'a [u8],
    sent: Vec<u8>,
}

impl Read for Origin<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Origin<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sent.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const REQUEST: &str = "POST /v1/api HTTP/1.1\r\nHost: api.example.test\r\nAccept: application/json\r\nContent-Type: application/json\r\n";

fn api() -> Result<BrokerRule> {
    let mut r = rule(
        "headers: {require: {Accept: application/json}, deny: [Cookie]}\n\
         content: {maxUploadBytes: 2, maxDownloadBytes: 3, uploadTypes: [application/json], downloadTypes: [application/json]}",
    )?;
    r.methods = vec!["POST".into()];
    r.paths = vec!["/v1/*".into()];
    validate(&r)?;
    Ok(r)
}

#[test]
fn single_exchange_reframes_bodies_and_counts_only_content() -> Result<()> {
    let r = api()?;
    let mut guest = Cursor::new(
        format!("{REQUEST}Transfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n0\r\n\r\nSECOND")
            .into_bytes(),
    );
    let mut upstream = Origin {
        input: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[1]\r\n0\r\n\r\nEXTRA",
        sent: vec![],
    };
    assert_eq!(
        transfer::exchange(
            &r,
            &r.domains[0],
            443,
            &mut guest,
            &|n, upload| {
                assert_eq!(n, if upload { 2 } else { 3 });
                Ok(())
            },
            &Vault::empty(),
            || Ok(&mut upstream)
        )?,
        (2, 3)
    );
    assert!(upstream.sent.ends_with(b"Content-Length: 2\r\n\r\n{}"));
    assert!(guest
        .into_inner()
        .ends_with(b"Content-Length: 3\r\n\r\n[1]"));
    Ok(())
}

#[test]
fn rejected_requests_never_start_upstream_tls() -> Result<()> {
    let r = api()?;
    let good = format!("{REQUEST}Content-Length: 2\r\n\r\n{{}}");
    for invalid in [
        good.replace("api.example.test", "other.example.test"),
        good.replace("POST", "GET"),
        good.replace("/v1/api", "/v1/%2e%2e/api"),
        good.replace("Accept:", "Accept-Other:"),
        good.replace("Content-Length:", "cookie: a=b\r\nContent-Length:"),
        good.replace(
            "Content-Length:",
            "Transfer-Encoding: chunked\r\nContent-Length:",
        ),
        good.replace("Content-Length: 2", "Content-Length: 3"),
        good.replace("Content-Type: application/json", "Content-Type: text/plain"),
    ] {
        let mut guest = Cursor::new(invalid.into_bytes());
        assert!(transfer::exchange::<Origin<'_>>(
            &r,
            &r.domains[0],
            443,
            &mut guest,
            &|_, _| Ok(()),
            &Vault::empty(),
            || panic!("unexpected upstream")
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn denied_responses_release_no_bytes() -> Result<()> {
    let r = api()?;
    for raw in [
        "302 Found\r\nLocation: https://other.example.test\r\nContent-Length: 0\r\n\r\n",
        "200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\ntrue",
        "200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
        "200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\nMZ",
        "200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n2\r\n[]\r\n0\r\n\r\n",
    ] {
        let mut guest = Cursor::new(format!("{REQUEST}Content-Length: 0\r\n\r\n").into_bytes());
        let size = guest.get_ref().len();
        let reply = format!("HTTP/1.1 {raw}");
        assert!(transfer::exchange(&r, &r.domains[0], 443, &mut guest, &|_, _| Ok(()), &Vault::empty(), || Ok(Origin { input: reply.as_bytes(), sent: vec![] })).is_err());
        assert_eq!(guest.into_inner().len(), size);
    }
    Ok(())
}

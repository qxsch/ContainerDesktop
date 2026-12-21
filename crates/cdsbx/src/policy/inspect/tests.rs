use super::*;
use std::io::{self, Cursor, Read, Write};

pub(super) fn rule(options: &str) -> Result<BrokerRule> {
    Ok(BrokerRule {
        action: Action::Allow,
        protocol: Some(BrokerProtocol::Https),
        domains: vec!["api.example.test".into()],
        inspection: Some(serde_yaml::from_str(options)?),
        ..Default::default()
    })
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
fn injection_forms_resolve_only_to_the_matching_service_route() -> Result<()> {
    let mut r = rule("inject: {header: Authorization, credential: 'cdsbx:copilot'}")?;
    assert_eq!(r.inspection, rule("inject: {bearer: copilot}")?.inspection);
    assert!(validate(&r).is_err());
    r.methods = vec!["POST".into()];
    r.paths = vec!["/v1/model".into()];
    validate(&r)?;
    let service = crate::Service {
        name: "MODEL".into(),
        domain: r.domains[0].clone(),
        method: "POST".into(),
        path: "/v1/model".into(),
        bearer: Some("copilot".into()),
    };
    assert_eq!(
        r.inspection.as_ref().unwrap().credential_target(&r)?,
        service.credential_target()?
    );
    assert!(simulate(&r, "POST", "/v1/model?other").is_err());
    assert!(simulate(&r, "GET", "/v1/model").is_err());
    let request = b"POST /v1/model HTTP/1.1\r\nHost: api.example.test\r\nContent-Type: application/json\r\nAuthorization: unwanted\r\n\r\n";
    assert!(transfer::exchange::<Origin<'_>>(
        &r,
        &r.domains[0],
        443,
        &mut Cursor::new(request.to_vec()),
        &|_, _| Ok(()),
        || panic!("guest authorization accepted")
    )
    .is_err());
    r.paths[0] = "/v1/*".into();
    assert!(validate(&r).is_err());
    for bad in [
        "{header: Cookie, credential: 'cdsbx:copilot'}",
        "{header: Authorization, credential: copilot}",
        "{header: Authorization, credential: 'cdsbx:copilot:other'}",
        "{bearer: 'cdsbx:copilot'}",
        "{bearer: copilot, header: Authorization}",
        "{bearer: copilot, secret: forbidden}",
    ] {
        assert!(rule(&format!("inject: {bad}")).is_err(), "{bad}");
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
        assert!(transfer::exchange(&r, &r.domains[0], 443, &mut guest, &|_, _| Ok(()), || Ok(Origin { input: reply.as_bytes(), sent: vec![] })).is_err());
        assert_eq!(guest.into_inner().len(), size);
    }
    Ok(())
}

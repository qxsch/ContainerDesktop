use super::*;
use std::{
    collections::VecDeque,
    fs,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

/// A world without a store, an environment or programs of its own: answers are queued, time is moved by hand.
#[derive(Default)]
struct Fake {
    stored: Mutex<HashMap<String, String>>,
    env: Mutex<HashMap<String, String>>,
    answers: Mutex<VecDeque<Result<(Fetched, Option<u64>), Failure>>>,
    fetches: AtomicUsize,
    delay: Mutex<Duration>,
    offset: Mutex<Duration>,
    /// What a provider's readiness program says: `None` is ready.
    unready: Mutex<Option<Failure>>,
}

impl Fake {
    /// The next answer of the program: a token, and how many seconds after it is asked for that it stops working.
    fn answer(&self, token: &str, expires_in: Option<u64>) {
        let fetched = Fetched {
            token: Some(Zeroizing::new(token.to_owned())),
            headers: Vec::new(),
            expires: None,
        };
        self.answers.lock().unwrap().push_back(Ok((fetched, expires_in)));
    }
    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
    fn advance(&self, seconds: u64) {
        *self.offset.lock().unwrap() += Duration::from_secs(seconds);
    }
}

impl Sources for Fake {
    fn stored(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(self.stored.lock().unwrap().get(name).cloned().map(Zeroizing::new))
    }
    fn has_stored(&self, name: &str) -> Result<bool> {
        Ok(self.stored.lock().unwrap().contains_key(name))
    }
    fn store(&self, name: &str, secret: &str) -> Result<()> {
        self.stored.lock().unwrap().insert(name.to_owned(), secret.to_owned());
        Ok(())
    }
    fn forget(&self, name: &str) -> Result<bool> {
        Ok(self.stored.lock().unwrap().remove(name).is_some())
    }
    fn env(&self, var: &str) -> Option<Zeroizing<String>> {
        self.env.lock().unwrap().get(var).cloned().map(Zeroizing::new)
    }
    fn fetch(&self, _: &[String], _: Format) -> Result<Fetched, Failure> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        thread::sleep(*self.delay.lock().unwrap());
        let (mut fetched, expires_in) = self.answers.lock().unwrap().pop_front().unwrap_or(Err(Failure::Timeout))?;
        fetched.expires = expires_in.map(|s| self.now() + Duration::from_secs(s));
        Ok(fetched)
    }
    fn check(&self, _: &[String]) -> Result<(), Failure> {
        self.unready.lock().unwrap().clone().map_or(Ok(()), Err)
    }
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000) + *self.offset.lock().unwrap()
    }
}

fn book(dir: Option<&Path>) -> (Book, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    (Book::with(dir, fake.clone(), Duration::ZERO), fake)
}

fn get<'a>(host: &'a str, path: &'a str) -> Request<'a> {
    Request { method: "GET", host, path }
}

fn header<'a>(presented: &'a Presented, name: &str) -> Option<&'a str> {
    presented
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn file(dir: &Path, text: &str) {
    fs::write(dir.join(registry::FILE), format!("version: 1\nkind: Credentials\ncredentials:\n{text}")).unwrap();
}

#[test]
fn the_built_in_github_credential_asks_gh_once_per_ttl() {
    let (book, fake) = book(None);
    fake.answer("ghs_first", None);
    fake.answer("ghs_second", None);
    let presented = book.present("github", &get("api.github.com", "/user")).unwrap();
    assert_eq!(header(&presented, "authorization"), Some("Bearer ghs_first"));
    book.present("github", &Request { method: "POST", host: "api.github.com", path: "/repos/a/b/issues" }).unwrap();
    assert_eq!(fake.fetches(), 1);
    fake.advance(299);
    book.present("github", &get("uploads.github.com", "/x")).unwrap();
    assert_eq!(fake.fetches(), 1);
    fake.advance(2);
    let presented = book.present("github", &get("api.github.com", "/user")).unwrap();
    assert_eq!(header(&presented, "authorization"), Some("Bearer ghs_second"));
    assert_eq!(fake.fetches(), 2);
}

#[test]
fn a_request_outside_the_scopes_is_refused_before_any_secret_is_asked_for() {
    let (book, fake) = book(None);
    fake.answer("ghs_x", None);
    for (method, host, path) in [
        ("GET", "github.com", "/"),
        ("GET", "api.github.com.evil.example", "/user"),
        ("GET", "evilapi.github.com", "/user"),
        ("GET", "example.org", "/user"),
    ] {
        let refusal = book.present("github", &Request { method, host, path }).err().unwrap();
        assert!(matches!(refusal, Refusal::Scope { .. }), "{host}: {refusal:?}");
        assert!(refusal.to_string().contains(&format!("{method} https://{host}{path}")), "{refusal}");
    }
    assert_eq!(fake.fetches(), 0);
    assert_eq!(book.present("nothing", &get("a.org", "/")).err(), Some(Refusal::Unknown("nothing".into())));
}

#[test]
fn a_scope_limits_method_and_path_too() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  issues:\n    env: ISSUES_TOKEN\n    scopes: ['GET|POST https://api.example.org/repos/*/*/issues/**']\n",
    );
    let (book, fake) = book(Some(dir.path()));
    fake.env.lock().unwrap().insert("ISSUES_TOKEN".into(), "t0k".into());
    let ok = |method, path| book.present("issues", &Request { method, host: "api.example.org", path }).is_ok();
    assert!(ok("GET", "/repos/a/b/issues") && ok("POST", "/repos/a/b/issues/7/comments"));
    assert!(!ok("DELETE", "/repos/a/b/issues/7"));
    assert!(!ok("GET", "/repos/a/issues") && !ok("GET", "/repos/a/b/pulls"));
}

#[test]
fn every_auth_form_puts_the_secret_where_the_credential_says() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  bearer:\n    env: S\n    scopes: ['https://a.example.org/**']\n  basic:\n    env: S\n    auth: {basic: robot}\n    scopes: ['https://a.example.org/**']\n  key:\n    env: S\n    auth: {header: x-api-key}\n    scopes: ['https://a.example.org/**']\n  prefixed:\n    env: S\n    auth: {header: PRIVATE-TOKEN, prefix: 'Token '}\n    scopes: ['https://a.example.org/**']\n",
    );
    let (book, fake) = book(Some(dir.path()));
    fake.env.lock().unwrap().insert("S".into(), "s3cret".into());
    let at = |name: &str| book.present(name, &get("a.example.org", "/x")).unwrap();
    assert_eq!(header(&at("bearer"), "Authorization"), Some("Bearer s3cret"));
    assert_eq!(header(&at("basic"), "Authorization"), Some("Basic cm9ib3Q6czNjcmV0"));
    assert_eq!(header(&at("key"), "x-api-key"), Some("s3cret"));
    let prefixed = at("prefixed");
    assert_eq!((prefixed.headers[0].0.as_str(), prefixed.headers[0].1.as_str()), ("PRIVATE-TOKEN", "Token s3cret"));
    assert_eq!(at("key").headers.len(), 1);
}

#[test]
fn a_secret_that_is_not_a_token_is_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    file(dir.path(), "  key:\n    env: S\n    scopes: ['https://a.example.org/**']\n");
    let (book, fake) = book(Some(dir.path()));
    for bad in ["S3CRETZ two", "S3CRETZ\nline", "S3CRETZ\ttab", ""] {
        fake.env.lock().unwrap().insert("S".into(), bad.into());
        let refusal = book.present("key", &get("a.example.org", "/")).err().unwrap();
        assert!(matches!(refusal, Refusal::Failed { .. }), "{bad:?}: {refusal:?}");
        assert!(!refusal.to_string().contains("S3CRETZ"), "{refusal}");
    }
}

#[test]
fn provider_headers_must_be_allowed() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  multi:\n    command: [acme]\n    format: json\n    auth: provider\n    allowHeaders: [X-Key, X-Tenant]\n    scopes: ['https://a.example.org/**']\n",
    );
    let (book, fake) = book(Some(dir.path()));
    let answer = |names: &[&str]| {
        let headers = names.iter().map(|n| ((*n).to_owned(), Zeroizing::new("v".to_owned()))).collect();
        let fetched = Fetched { token: None, headers, expires: None };
        fake.answers.lock().unwrap().push_back(Ok((fetched, None)));
    };
    answer(&["X-Key", "x-tenant"]);
    let presented = book.present("multi", &get("a.example.org", "/")).unwrap();
    assert_eq!(presented.headers.len(), 2);
    book.reload();
    answer(&["X-Key", "X-Other"]);
    let refusal = book.present("multi", &get("a.example.org", "/")).err().unwrap();
    assert!(refusal.to_string().contains("`X-Other`") && refusal.to_string().contains("allowHeaders"), "{refusal}");
}

#[test]
fn a_program_that_says_when_it_expires_is_not_used_in_its_last_minute() {
    let (book, fake) = book(None);
    fake.answer("a", Some(150));
    fake.answer("b", Some(3 * 3600));
    fake.answer("c", Some(30));
    fake.answer("d", None);
    let token = |book: &Book| {
        let p = book.present("github", &get("api.github.com", "/")).unwrap();
        header(&p, "authorization").unwrap().to_owned()
    };
    assert_eq!(token(&book), "Bearer a");
    // It works for 150 seconds, minus the minute in reserve.
    fake.advance(89);
    assert_eq!(token(&book), "Bearer a");
    fake.advance(2);
    assert_eq!(token(&book), "Bearer b");
    // It said three hours; the provider's own limit is one.
    fake.advance(3599);
    assert_eq!((token(&book), fake.fetches()), ("Bearer b".to_owned(), 2));
    fake.advance(2);
    assert_eq!(token(&book), "Bearer c");
    // Thirty seconds left is less than the minute kept in reserve: never reused.
    assert_eq!(token(&book), "Bearer d");
}

#[test]
fn one_request_at_a_time_asks_the_program() {
    let (book, fake) = book(None);
    let book = Arc::new(book);
    *fake.delay.lock().unwrap() = Duration::from_millis(150);
    fake.answer("only", None);
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let book = book.clone();
            thread::spawn(move || {
                let p = book.present("github", &get("api.github.com", "/user")).unwrap();
                header(&p, "authorization").unwrap().to_owned()
            })
        })
        .collect();
    for worker in workers {
        assert_eq!(worker.join().unwrap(), "Bearer only");
    }
    assert_eq!(fake.fetches(), 1);
}

#[test]
fn an_upstream_refusal_drops_the_reused_secret() {
    let (book, fake) = book(None);
    fake.answer("old", None);
    fake.answer("new", None);
    book.present("github", &get("api.github.com", "/")).unwrap();
    Present::reject(&book, "github");
    let p = book.present("github", &get("api.github.com", "/")).unwrap();
    assert_eq!(header(&p, "authorization"), Some("Bearer new"));
}

#[test]
fn a_changed_grant_is_not_served_from_the_old_answer_and_a_removed_one_stops_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let scopes = "    scopes: ['https://a.example.org/**']\n";
    file(dir.path(), &format!("  tool:\n    command: [one]\n{scopes}"));
    let (book, fake) = book(Some(dir.path()));
    fake.answer("from-one", None);
    fake.answer("from-two", None);
    let token = || {
        let p = book.present("tool", &get("a.example.org", "/"))?;
        Ok::<_, Refusal>(header(&p, "authorization").unwrap().to_owned())
    };
    assert_eq!(token().unwrap(), "Bearer from-one");
    assert_eq!(token().unwrap(), "Bearer from-one");
    thread::sleep(Duration::from_millis(20));
    file(dir.path(), &format!("  tool:\n    command: [two]\n{scopes}"));
    assert_eq!(token().unwrap(), "Bearer from-two");
    file(dir.path(), "  other:\n    env: X\n    scopes: ['https://a.example.org/**']\n");
    assert_eq!(token().err(), Some(Refusal::Unknown("tool".into())));
    assert_eq!(fake.fetches(), 2);
}

#[test]
fn a_missing_secret_says_how_to_add_it() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  stored:\n    scopes: ['https://a.example.org/**']\n  fromenv:\n    env: NOT_SET_ANYWHERE\n    scopes: ['https://a.example.org/**']\n",
    );
    let (book, fake) = book(Some(dir.path()));
    let stored = book.present("stored", &get("a.example.org", "/")).err().unwrap();
    assert!(stored.to_string().contains("cdsbx credential set stored"), "{stored}");
    let env = book.present("fromenv", &get("a.example.org", "/")).err().unwrap();
    assert!(env.to_string().contains("NOT_SET_ANYWHERE"), "{env}");
    fake.store("stored", "abc").unwrap();
    assert_eq!(header(&book.present("stored", &get("a.example.org", "/")).unwrap(), "authorization"), Some("Bearer abc"));
    // Rotating a stored secret takes effect at once: it is read on every request.
    fake.store("stored", "def").unwrap();
    assert_eq!(header(&book.present("stored", &get("a.example.org", "/")).unwrap(), "authorization"), Some("Bearer def"));
}

#[test]
fn a_program_that_is_not_installed_says_what_to_do() {
    let (book, fake) = book(None);
    fake.answers.lock().unwrap().push_back(Err(Failure::Missing("gh".into())));
    let refusal = book.present("github", &get("api.github.com", "/")).err().unwrap();
    let text = refusal.to_string();
    assert!(text.contains("`gh` is not installed") && text.contains("gh auth login"), "{text}");
}

#[test]
fn refusals_are_safe_to_log() {
    let refusals = [
        Refusal::Unknown("x".into()),
        Refusal::Scope { name: "x".into(), request: "GET https://a.org/v1".into() },
        Refusal::Missing { name: "x".into(), how: "store it with `cdsbx credential set x`".into() },
        Refusal::Failed { name: "x".into(), why: Failure::Timeout.to_string() },
        Refusal::Invalid { name: "x".into(), why: "the file is named a.yaml".into() },
    ];
    for refusal in refusals {
        let text = refusal.to_string();
        assert!(crate::policy::reason_is_safe(&text), "{text}");
    }
}

// What the profiles and sandboxes of a host name, and whether the host can serve it.

use crate::{
    credentials::{
        inventory::{self, Index, Place},
        manage::Removed,
    },
    Policy,
};
use cdsbx_spec::{
    credential::{Grant, Need, Role},
    scope::Scope,
    Report, Severity,
};

fn policy(text: &str) -> Policy {
    Policy::from_yaml(serde_yaml::from_str(text).unwrap()).unwrap()
}

/// What a rule that calls `call` with `credential` needs.
fn calling(credential: &str, call: &str) -> Vec<Need> {
    let text = format!("mode: rules\nrules:\n  - {{call: '{call}', as: API, credential: {credential}}}\n");
    inventory::needs_of(&policy(&text))
}

fn scopes(need: &Need) -> Vec<String> {
    need.scopes.iter().map(Scope::text).collect()
}

fn codes(report: &Report) -> Vec<&str> {
    report.items.iter().map(|d| d.code).collect()
}

#[test]
fn a_policy_says_which_credentials_it_names_and_what_it_sends_with_each() {
    let calls = policy(
        "mode: rules\nrules:\n  - {call: 'GET|POST https://api.example.org/v1/**', as: MODEL, credential: work}\n  - {call: GET https://api.example.org/health, as: MODEL, credential: work}\n  - {call: GET https://plain.example.org/x, as: PLAIN}\n",
    );
    let needs = inventory::needs_of(&calls);
    assert_eq!(needs.len(), 1);
    assert_eq!((needs[0].name.as_str(), needs[0].role, needs[0].at.as_str()), ("work", Role::Call, "call MODEL"));
    assert_eq!(scopes(&needs[0]), ["GET|POST https://api.example.org/v1/**", "GET https://api.example.org/health"]);

    let inspected = policy(
        "mode: rules\nrules:\n  - {name: api, action: allow, protocol: https, domains: [api.example.org, uploads.example.org], inspect: true, methods: [GET, HEAD], paths: [/v1/**], inject: {credential: work}}\n  - {action: allow, protocol: https, domains: [head.example.org], inspect: true, methods: [HEAD], inject: {credential: other}}\n  - {allow: 'https://nothing.example.org'}\n",
    );
    let needs = inventory::needs_of(&inspected);
    assert_eq!(needs.len(), 2);
    assert_eq!((needs[0].name.as_str(), needs[0].role, needs[0].at.as_str()), ("work", Role::Inject, "rule api"));
    // The credential serves what it can: GET, on both hosts. HEAD is never forwarded with a credential.
    assert_eq!(scopes(&needs[0]), ["GET https://api.example.org/v1/**", "GET https://uploads.example.org/v1/**"]);
    assert_eq!(needs[1].at, "rules[1]");
    assert!(needs[1].scopes.is_empty());
    assert!(inventory::needs_of(&policy("mode: none")).is_empty());
}

#[test]
fn the_index_offers_the_names_of_the_document_being_edited_first() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  github-enterprise:\n    env: X\n    scopes: ['https://ghe.example.org/**']\n  unused:\n    env: Y\n    scopes: ['https://a.example.org/**']\n",
    );
    let (book, _) = book(Some(dir.path()));
    let mut index = Index::default();
    index.add(&Place::profile("dev"), calling("work", "GET https://api.example.org/x"));
    let mut both = calling("work", "GET https://api.example.org/x");
    both.extend(calling("github", "GET https://api.github.com/user"));
    index.add(&Place::profile("ci"), both);
    index.add(&Place::sandbox("shop"), calling("github", "GET https://api.github.com/user"));

    let names = |list: &[inventory::Suggestion]| list.iter().map(|s| s.name.clone()).collect::<Vec<_>>();
    let all = index.suggest(&book, &[]);
    // Used twice each: by name. Then what the host defines and nothing names yet.
    assert_eq!(names(&all), ["github", "work", "github-enterprise", "unused"]);

    let here = index.suggest(&book, &["unused".into(), "Not A Name".into(), "mine".into()]);
    assert_eq!(names(&here), ["mine", "unused", "github", "work", "github-enterprise"]);
    assert!(here[0].here && here[0].origin.is_none() && here[0].used_by.is_empty());
    let github = here.iter().find(|s| s.name == "github").unwrap();
    assert_eq!(github.origin, Some(Origin::Builtin));
    assert_eq!(github.used_by, ["profile ci", "sandbox shop"]);
    assert_eq!(here.iter().find(|s| s.name == "unused").unwrap().origin, Some(Origin::File));

    // A draft of a profile replaces what is saved of it.
    let index = index.without(&Place::profile("dev"));
    let work = index.uses("work");
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].place, Place::profile("ci"));
    assert_eq!(work[0].scopes, ["GET https://api.example.org/x"]);
    assert_eq!(index.without(&Place::profile("ci")).names().collect::<Vec<_>>(), ["github"]);
}

#[test]
fn a_check_names_what_this_host_lacks() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  narrow:\n    env: SET\n    scopes: ['GET https://api.example.org/v1/**']\n  open:\n    env: SET\n  split:\n    env: SET\n    scopes: ['GET https://api.example.org/v1/**', 'POST https://api.example.org/v1/**']\n  stored:\n    scopes: ['https://api.example.org/**']\n  tool:\n    command: [cdsbx-test-no-such-program]\n    scopes: ['https://api.example.org/**']\n  old:\n    scopes: ['https://api.example.org/**']\n    expires: 2033-01-01\n  fresh:\n    scopes: ['https://api.example.org/**']\n    expires: 2099-01-01\n",
    );
    let (book, fake) = book(Some(dir.path()));
    fake.env.lock().unwrap().insert("SET".into(), "s".into());
    let check = |credential: &str, call: &str| inventory::check(&calling(credential, call), &book);

    let unknown = check("nobody", "GET https://api.example.org/x");
    assert_eq!(codes(&unknown), ["credential-unknown"]);
    assert_eq!(unknown.items[0].severity, Severity::Error);
    assert!(unknown.items[0].hint.as_deref().unwrap().contains("cdsbx credential add nobody"));

    assert!(check("narrow", "GET https://api.example.org/v1/models").items.is_empty());
    let scope = check("narrow", "POST https://api.example.org/v1/models");
    assert_eq!(codes(&scope), ["credential-scope"]);
    assert_eq!(scope.items[0].severity, Severity::Error);
    assert!(scope.items[0].message.contains("POST https://api.example.org/v1/models"), "{:?}", scope.items[0]);
    // Several wildcards under one scope are judged by what they can match, not by their text.
    assert!(check("narrow", "GET https://api.example.org/v1/*/items/**").items.is_empty());
    assert_eq!(codes(&check("narrow", "GET https://api.example.org/**")), ["credential-scope"]);
    // A credential that names no scopes may be used for any address and method.
    assert!(check("open", "DELETE https://anywhere.example.org/x").items.is_empty());
    // Scopes that each name one method together allow a call that names both, and a refusal names only what fails.
    assert!(check("split", "GET|POST https://api.example.org/v1/models").items.is_empty());
    let partly = check("split", "GET|POST|DELETE https://api.example.org/v1/models");
    assert_eq!(codes(&partly), ["credential-scope"]);
    let message = &partly.items[0].message;
    assert!(message.contains(" DELETE https://api.example.org/v1/models,") && !message.contains("GET"), "{message}");

    assert_eq!(codes(&check("stored", "GET https://api.example.org/x")), ["credential-secret-missing"]);
    fake.store("stored", "abc").unwrap();
    assert!(check("stored", "GET https://api.example.org/x").items.is_empty());

    assert_eq!(codes(&check("tool", "GET https://api.example.org/x")), ["credential-provider-missing"]);

    fake.store("old", "abc").unwrap();
    fake.store("fresh", "abc").unwrap();
    assert_eq!(codes(&check("old", "GET https://api.example.org/x")), ["credential-expired"]);
    assert!(check("fresh", "GET https://api.example.org/x").items.is_empty());

    // Each credential is asked about once, however many rules name it.
    let mut twice = calling("stored", "GET https://api.example.org/a");
    twice.extend(calling("stored", "GET https://api.example.org/b"));
    fake.forget("stored").unwrap();
    assert_eq!(codes(&inventory::check(&twice, &book)), ["credential-secret-missing"]);
}

#[test]
fn rules_must_stay_inside_the_scopes_of_their_credential_before_a_sandbox_starts() {
    let dir = tempfile::tempdir().unwrap();
    file(
        dir.path(),
        "  narrow:\n    env: SET\n    scopes: ['GET https://api.example.org/v1/**']\n  open:\n    env: SET\n  stored:\n    scopes: ['https://api.example.org/**']\n",
    );
    let (book, fake) = book(Some(dir.path()));
    let calling = |credential: &str, call: &str| {
        format!("mode: rules\nrules:\n  - {{call: {call}, as: API, credential: {credential}}}\n")
    };
    let ensure = |text: String| inventory::ensure_usable(&policy(&text), &book);

    ensure(calling("narrow", "'GET https://api.example.org/v1/models'")).unwrap();
    ensure(calling("narrow", "['GET https://api.example.org/v1/models', 'GET https://api.example.org/v1/keys/*']")).unwrap();
    // No scopes: any address and method, in a list as well.
    ensure(calling("open", "['DELETE https://api.example.org/x', 'POST https://api.example.org/y']")).unwrap();
    // A secret that is not stored yet can be stored after the start, so it does not stop one.
    ensure(calling("stored", "'GET https://api.example.org/x'")).unwrap();
    assert!(!fake.has_stored("stored").unwrap());

    // One address outside the scopes is enough, and only that one is named.
    let list = "['GET https://api.example.org/v1/models', 'POST https://api.example.org/v1/models']";
    let refused = ensure(calling("narrow", list)).unwrap_err().to_string();
    assert!(refused.contains("does not allow POST https://api.example.org/v1/models"), "{refused}");
    assert!(!refused.contains("GET"), "{refused}");
    let unknown = ensure(calling("nobody", "'GET https://api.example.org/x'")).unwrap_err().to_string();
    assert!(unknown.contains("no credential is named `nobody`"), "{unknown}");

    // The definitions are enough to tell: no secret is read and no program is run.
    let needs = inventory::needs_of(&policy(&calling("narrow", list)));
    assert_eq!(codes(&inventory::check_rules(&needs, &book)), ["credential-scope"]);
    assert_eq!(fake.fetches(), 0);
}

#[test]
fn saving_a_profile_is_refused_for_what_a_credential_does_not_allow_and_for_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    file(dir.path(), "  narrow:\n    env: SET\n    scopes: ['GET https://api.example.org/v1/**']\n  open:\n    env: SET\n");
    let (book, fake) = book(Some(dir.path()));
    let calling = |credential: &str, call: &str| {
        format!("mode: rules\nrules:\n  - {{call: {call}, as: API, credential: {credential}}}\n")
    };
    let save = |text: String| inventory::ensure_within_scopes(&policy(&text), &book);

    save(calling("narrow", "'GET https://api.example.org/v1/models'")).unwrap();
    save(calling("open", "['DELETE https://api.example.org/x', 'POST https://api.example.org/y']")).unwrap();
    // A credential that nothing defines yet is left to a start: the profile may be written first, or for another host.
    save(calling("nobody", "'GET https://api.example.org/x'")).unwrap();

    let list = "['GET https://api.example.org/v1/models', 'DELETE https://api.example.org/v1/models']";
    let refused = save(calling("narrow", list)).unwrap_err().to_string();
    assert!(
        refused.starts_with("the network rules ask more of a credential than it allows: ")
            && refused.contains("credential `narrow` does not allow DELETE https://api.example.org/v1/models"),
        "{refused}"
    );
    assert!(!refused.contains("GET"), "{refused}");
    // Nothing is read for it, as for a start.
    assert_eq!(fake.fetches(), 0);
}

#[test]
fn a_provider_that_says_it_is_not_ready_is_warned_about_by_a_check() {
    let dir = tempfile::tempdir().unwrap();
    // A program that is certainly installed, so only the readiness answer decides.
    let probe = std::env::current_exe().unwrap();
    let probe = probe.display();
    fs::create_dir(dir.path().join(registry::PROVIDERS)).unwrap();
    fs::write(
        dir.path().join(registry::PROVIDERS).join("probe.yaml"),
        format!("version: 1\nkind: CredentialProvider\nname: probe\ncommand: ['{probe}']\ncheck: ['{probe}']\nscopes: ['https://api.example.org/**']\nsetup: Sign in to the probe.\n"),
    )
    .unwrap();
    file(dir.path(), "  probed:\n    provider: probe\n");
    let (book, fake) = book(Some(dir.path()));
    let check = || inventory::check(&calling("probed", "GET https://api.example.org/x"), &book);
    assert!(check().items.is_empty());
    *fake.unready.lock().unwrap() = Some(Failure::Failed { code: Some(1), hint: None });
    let report = check();
    assert_eq!(codes(&report), ["credential-provider-not-ready"]);
    let message = &report.items[0].message;
    assert!(message.contains("exited with code 1") && message.contains("Sign in to the probe."), "{message}");
    // Nothing was asked for a token: a check never fetches.
    assert_eq!(fake.fetches(), 0);
}

#[test]
fn credentials_are_defined_changed_and_removed_through_the_book() {
    let dir = tempfile::tempdir().unwrap();
    let (book, fake) = book(Some(dir.path()));
    let grant = Grant {
        scopes: vec!["GET https://api.example.org/**".into()],
        ..Grant::default()
    };
    book.define("mine", grant.clone(), false).unwrap();
    let again = book.define("mine", grant.clone(), false).unwrap_err().to_string();
    assert!(again.contains("already defined") && again.contains("--replace"), "{again}");
    book.define("mine", grant, true).unwrap();
    assert_eq!(book.summary("mine").unwrap().state, State::Missing);
    book.set_secret("mine", "abc").unwrap();
    assert_eq!(book.summary("mine").unwrap().state, State::Ready);
    // The secret is in the store, never in the file.
    assert!(!fs::read_to_string(dir.path().join(registry::FILE)).unwrap().contains("abc"));

    assert_eq!(book.remove("mine", true).unwrap(), Removed { definition: true, secret: false });
    assert!(book.summary("mine").is_none());
    assert!(fake.has_stored("mine").unwrap());
    assert_eq!(book.remove("mine", false).unwrap(), Removed { definition: false, secret: true });
    assert!(book.remove("mine", false).unwrap_err().to_string().contains("no credential"));
    assert!(book.remove("github", false).unwrap_err().to_string().contains("built in"));

    let bad = "version: 1\nkind: Credentials\ncredentials:\n  Bad_Name: {env: X}\n";
    assert!(book.save_text(bad).is_err());
    let good = "version: 1\nkind: Credentials\ncredentials:\n  a:\n    env: X\n    scopes: ['GET https://a.example.org/**']\n";
    assert!(book.save_text(good).unwrap().items.is_empty());
    assert!(book.summary("a").is_some());
    assert_eq!(book.text().unwrap(), good);
}

#[test]
fn providers_are_created_changed_and_removed_through_the_book() {
    let dir = tempfile::tempdir().unwrap();
    let (book, _) = book(Some(dir.path()));
    let text = cdsbx_spec::credential::provider_skeleton("acme");
    assert!(book.save_provider("acme", &text, true).unwrap().items.is_empty());
    assert!(book.registry().providers.contains_key("acme"), "what was written is read at once");
    assert_eq!(book.provider_text("acme").unwrap(), text);
    assert_eq!(Book::provider_named(&text).unwrap(), "acme");
    assert!(Book::check_provider_text("acme", "a: [").has_errors());
    let renamed = Book::check_provider_text("acme", &text.replace("name: acme", "name: other"));
    assert!(renamed.items.iter().any(|d| d.code == "provider-name" && d.path == "name"), "{renamed:?}");
    assert!(Book::check_provider_text("other", &text).has_errors(), "the file of another provider keeps its own name");

    file(dir.path(), "  uses-acme:\n    provider: acme\n  github-too:\n    provider: gh\n    scopes: ['GET https://api.github.com/**']\n");
    assert!(book.summary("uses-acme").is_some_and(|s| s.state != State::Invalid), "the provider gives it scopes and a program");
    assert_eq!(book.remove_provider("acme").unwrap(), ["uses-acme"], "the credentials left without a provider");
    assert_eq!(book.summary("uses-acme").unwrap().state, State::Invalid);

    // A file of the name of the built-in provider takes its place, and removing it brings the built-in one back.
    let builtin = book.provider_text("gh").unwrap();
    book.save_provider("gh", &builtin.replace("ttl: 5m", "ttl: 2m"), false).unwrap();
    assert_eq!(book.registry().providers["gh"].origin, Origin::File);
    let replaces = |book: &Book| book.list().providers.iter().find(|p| p.name == "gh").map(|p| p.replaces_builtin);
    assert_eq!(replaces(&book), Some(true));
    assert_eq!(book.remove_provider("gh").unwrap(), Vec::<String>::new());
    assert_eq!(book.registry().providers["gh"].origin, Origin::Builtin);
    assert_eq!(replaces(&book), Some(false));
    assert!(book.remove_provider("gh").unwrap_err().to_string().contains("built in"));
}

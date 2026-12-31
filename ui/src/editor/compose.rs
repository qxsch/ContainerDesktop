//! Docker Compose files: what the Compose Specification says about a file, and what only the whole file shows, such as a
//! `depends_on` that names a service that is not there.
use super::complete::{self, Source};
use super::json::{self, Issue, Model, Rules, Shaper, Target};
use super::lex::{indent, split_comment, split_key, unquote};
use super::locate::Seg;
use super::schema::{Completion, Finding, Level, Schema};
use super::shape::{Field, Node};
use cdsbx_spec::closest;
use serde_yaml::{Mapping, Value as Yaml};
use std::sync::LazyLock;

/// The Compose Specification, as `scripts/yaml-schemas.py` makes it.
static MODEL: LazyLock<Model> = LazyLock::new(|| Model::parse(include_str!("schemas/compose.json")));

/// The keys at the top of a file, and what each one holds.
static FIELDS: LazyLock<&'static [Field]> = LazyLock::new(|| match Shaper::new(&MODEL).node(&MODEL.root) {
    Node::Map(fields) => fields,
    _ => &[],
});

pub struct ComposeSchema;

/// The schema of a Compose file.
pub static COMPOSE: ComposeSchema = ComposeSchema;

impl Schema for ComposeSchema {
    fn validate(&self, text: &str) -> Vec<Finding> {
        let Ok(mut document) = serde_yaml::from_str::<Yaml>(text) else { return Vec::new() };
        if document.is_null() {
            return Vec::new();
        }
        // `<<: *base` copies what an anchor holds into a mapping; left alone it would read as a field called `<<`.
        let _ = document.apply_merge();
        let rules = Rules { interpolation: true, unknown: None, null_ok: false };
        let mut issues = json::check(&MODEL, &MODEL.root, &document, rules);
        issues.extend(references(&document));
        json::findings(text, 1, issues)
    }

    fn complete(&self, text: &str, caret: usize, explicit: bool) -> Option<Completion> {
        let source = ComposeSource { names: Names::scanned(text), explicit };
        complete::complete(&source, text, caret, explicit)
    }
}

/// A kind of thing that a part of a file calls by name.
#[derive(Clone, Copy)]
struct Thing {
    what: &'static str,
    section: &'static str,
    /// Names that exist without being defined.
    always: &'static [&'static str],
}

const SERVICE: Thing = Thing { what: "service", section: "services", always: &[] };
const NETWORK: Thing = Thing { what: "network", section: "networks", always: &["default"] };
const VOLUME: Thing = Thing { what: "volume", section: "volumes", always: &[] };
const SECRET: Thing = Thing { what: "secret", section: "secrets", always: &[] };
const CONFIG: Thing = Thing { what: "config", section: "configs", always: &[] };

/// The names that the top level of a file defines.
#[derive(Default)]
struct Names {
    services: Vec<String>,
    networks: Vec<String>,
    volumes: Vec<String>,
    secrets: Vec<String>,
    configs: Vec<String>,
}

impl Names {
    fn get(&self, thing: Thing) -> &[String] {
        match thing.section {
            "services" => &self.services,
            "networks" => &self.networks,
            "volumes" => &self.volumes,
            "secrets" => &self.secrets,
            _ => &self.configs,
        }
    }

    /// What a parsed file defines.
    fn parsed(root: &Mapping) -> Self {
        let section = |name: &str| -> Vec<String> {
            root.get(name).and_then(Yaml::as_mapping).map(|map| map.keys().map(json::key_text).collect()).unwrap_or_default()
        };
        Self {
            services: section("services"),
            networks: section("networks"),
            volumes: section("volumes"),
            secrets: section("secrets"),
            configs: section("configs"),
        }
    }

    /// What the lines of a file define. They are read by their indentation alone, so that this works on a file that does
    /// not parse while somebody types it.
    fn scanned(text: &str) -> Self {
        Self {
            services: under(text, "services"),
            networks: under(text, "networks"),
            volumes: under(text, "volumes"),
            secrets: under(text, "secrets"),
            configs: under(text, "configs"),
        }
    }
}

/// The keys that stand directly under the top-level key `section`.
fn under(text: &str, section: &str) -> Vec<String> {
    let (mut found, mut inside, mut column) = (Vec::new(), false, None);
    for raw in text.lines() {
        let code = split_comment(raw).0.trim_end();
        if code.trim().is_empty() {
            continue;
        }
        let at = indent(code);
        if at == 0 {
            inside = split_key(code).is_some_and(|(key, _)| unquote(key) == section);
            column = None;
        } else if inside && at == *column.get_or_insert(at) {
            if let Some((key, _)) = split_key(&code[at..]) {
                found.push(unquote(key));
            }
        }
    }
    found
}

fn key(name: &str) -> Seg {
    Seg::Key(name.to_owned())
}

/// The path of a field of a service.
fn field(service: &str, field: &str) -> Vec<Seg> {
    vec![key("services"), key(service), key(field)]
}

/// The names that a value lists: the items of a list, or the keys of a mapping.
fn listed(value: &Yaml) -> Vec<(Seg, Target, String)> {
    match value {
        Yaml::Sequence(items) => items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| Some((Seg::Idx(i), Target::Value, item.as_str()?.to_owned())))
            .collect(),
        Yaml::Mapping(map) => map
            .keys()
            .map(|name| {
                let name = json::key_text(name);
                (key(&name), Target::Key, name)
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The name of the volume that a mount in the short syntax (`data:/var/lib/db:ro`) takes its files from, when that is a
/// named volume and not a folder of the machine.
fn named_volume(spec: &str) -> Option<&str> {
    let (source, rest) = spec.split_once(':')?;
    let drive = source.len() == 1 && source.chars().all(|c| c.is_ascii_alphabetic()) && rest.starts_with(['\\', '/']);
    let folder = source.is_empty() || drive || source.starts_with(['.', '~']) || source.contains(['/', '\\', '$']);
    (!folder).then_some(source)
}

/// A port as written in the short syntax (`127.0.0.1:8080:80/tcp`) or in the long one.
struct Port {
    ip: String,
    /// The published port, or range, as written.
    host: Option<String>,
    target: Option<String>,
    protocol: String,
}

impl Port {
    fn of(item: &Yaml) -> Option<Self> {
        match item {
            Yaml::Number(n) => Some(Self { ip: String::new(), host: None, target: Some(n.to_string()), protocol: "tcp".into() }),
            Yaml::String(text) => Self::short(text),
            Yaml::Mapping(long) => {
                let text = |name: &str| match long.get(name)? {
                    Yaml::Number(n) => Some(n.to_string()),
                    Yaml::String(text) => Some(text.clone()),
                    _ => None,
                };
                Some(Self {
                    ip: text("host_ip").unwrap_or_default(),
                    host: text("published"),
                    target: text("target"),
                    protocol: text("protocol").unwrap_or_else(|| "tcp".into()).to_lowercase(),
                })
            }
            _ => None,
        }
    }

    fn short(text: &str) -> Option<Self> {
        if text.contains('$') {
            return None;
        }
        let (ports, protocol) = text.split_once('/').unwrap_or((text, "tcp"));
        // An IPv6 address is in brackets, and its colons are not separators.
        let (ip, ports) = match ports.strip_prefix('[') {
            Some(rest) => rest.split_once("]:")?,
            None => ("", ports),
        };
        let parts: Vec<&str> = ports.split(':').collect();
        let (ip, host, target) = match (parts.as_slice(), ip) {
            ([target], _) => (ip, None, *target),
            ([host, target], _) => (ip, Some(*host), *target),
            ([address, host, target], "") => (*address, Some(*host), *target),
            _ => return None,
        };
        Some(Self {
            ip: ip.to_owned(),
            host: host.map(str::to_owned),
            target: Some(target.to_owned()),
            protocol: protocol.to_lowercase(),
        })
    }
}

/// What is wrong with a port, or a range of ports, as written.
fn check_port(text: &str) -> Result<(), String> {
    if text.contains('$') {
        return Ok(());
    }
    let number = |part: &str| part.parse::<u64>().ok();
    let valid = |port: u64| (1..=65535).contains(&port);
    match text.split_once('-') {
        Some((first, last)) => match (number(first), number(last)) {
            (Some(a), Some(b)) if valid(a) && valid(b) && a <= b => Ok(()),
            _ => Err(format!("`{text}` is not a range of ports: write `first-last`, both from 1 to 65535")),
        },
        None => match number(text) {
            Some(port) if valid(port) => Ok(()),
            Some(_) => Err(format!("`{text}` is not a port: ports are from 1 to 65535")),
            None => Err(format!("`{text}` is not a port number")),
        },
    }
}

/// Whether two addresses of the host take the same connections: an empty one, or all addresses, takes them all.
fn overlap(a: &str, b: &str) -> bool {
    let all = |ip: &str| matches!(ip, "" | "0.0.0.0" | "::");
    a == b || all(a) || all(b)
}

struct Published {
    service: String,
    ip: String,
    port: u64,
    protocol: String,
}

/// Walks the services of a parsed file and reports what they refer to without it being there.
struct Walk<'a> {
    names: &'a Names,
    /// An `include` brings in names that this file does not show.
    open: bool,
    issues: Vec<Issue>,
    ports: Vec<Published>,
}

/// What only the whole file can tell: the names that a service refers to have to be defined, a port has to be one, and
/// two services cannot publish the same one.
fn references(document: &Yaml) -> Vec<Issue> {
    let Some(root) = document.as_mapping() else { return Vec::new() };
    let Some(services) = root.get("services").and_then(Yaml::as_mapping) else { return Vec::new() };
    let names = Names::parsed(root);
    let mut walk = Walk { names: &names, open: root.contains_key("include"), issues: Vec::new(), ports: Vec::new() };
    for (name, service) in services {
        if let Some(service) = service.as_mapping() {
            walk.service(&json::key_text(name), service);
        }
    }
    walk.issues
}

impl Walk<'_> {
    fn service(&mut self, name: &str, service: &Mapping) {
        let here = vec![key("services"), key(name)];
        if !["image", "build", "extends", "provider"].iter().any(|origin| service.contains_key(*origin)) {
            let issue = Issue::new(&here, Target::Key, Level::Error, "has neither `image` nor `build`")
                .hint("say where the container comes from: `image: nginx` or `build: .`");
            self.issues.push(issue);
        }

        if let Some(value) = service.get("depends_on") {
            for (part, target, other) in listed(value) {
                let mut path = field(name, "depends_on");
                path.push(part);
                if other == name {
                    self.issues.push(Issue::new(&path, target, Level::Error, "a service cannot depend on itself"));
                } else {
                    self.undefined(&path, target, SERVICE, &other);
                }
            }
        }
        for links in ["links", "volumes_from"] {
            let Some(value) = service.get(links) else { continue };
            for (part, target, item) in listed(value) {
                // `name:alias` and `name:ro` name a service; `container:name` is a container that the file does not hold.
                let other = item.split(':').next().unwrap_or_default();
                if item.starts_with("container:") || other == name {
                    continue;
                }
                let mut path = field(name, links);
                path.push(part);
                self.undefined(&path, target, SERVICE, other);
            }
        }

        if let Some(mode) = service.get("network_mode").and_then(Yaml::as_str) {
            if let Some(other) = mode.strip_prefix("service:") {
                self.undefined(&field(name, "network_mode"), Target::Value, SERVICE, other);
            }
            if service.contains_key("networks") {
                let issue = Issue::new(&field(name, "networks"), Target::Key, Level::Error, "cannot be combined with `network_mode`")
                    .hint("`network_mode` joins the network of another service or of the host; `networks` attaches to networks of its own: use one");
                self.issues.push(issue);
            }
        } else if let Some(value) = service.get("networks") {
            for (part, target, network) in listed(value) {
                let mut path = field(name, "networks");
                path.push(part);
                self.undefined(&path, target, NETWORK, &network);
            }
        }

        match service.get("extends") {
            Some(Yaml::String(base)) => self.undefined(&field(name, "extends"), Target::Value, SERVICE, base),
            // With a `file` the service is defined in another file.
            Some(Yaml::Mapping(extends)) if !extends.contains_key("file") => {
                if let Some(base) = extends.get("service").and_then(Yaml::as_str) {
                    let mut path = field(name, "extends");
                    path.push(key("service"));
                    self.undefined(&path, Target::Value, SERVICE, base);
                }
            }
            _ => {}
        }

        if let Some(Yaml::Sequence(items)) = service.get("volumes") {
            for (i, item) in items.iter().enumerate() {
                let mut path = field(name, "volumes");
                path.push(Seg::Idx(i));
                match item {
                    Yaml::String(spec) => {
                        if let Some(volume) = named_volume(spec) {
                            self.undefined(&path, Target::Value, VOLUME, volume);
                        }
                    }
                    Yaml::Mapping(long) if long.get("type").and_then(Yaml::as_str) == Some("volume") => {
                        if let Some(source) = long.get("source").and_then(Yaml::as_str) {
                            path.push(key("source"));
                            self.undefined(&path, Target::Value, VOLUME, source);
                        }
                    }
                    _ => {}
                }
            }
        }

        for (list, thing) in [("secrets", SECRET), ("configs", CONFIG)] {
            let Some(Yaml::Sequence(items)) = service.get(list) else { continue };
            for (i, item) in items.iter().enumerate() {
                let mut path = field(name, list);
                path.push(Seg::Idx(i));
                match item {
                    Yaml::String(other) => self.undefined(&path, Target::Value, thing, other),
                    Yaml::Mapping(long) => {
                        if let Some(source) = long.get("source").and_then(Yaml::as_str) {
                            path.push(key("source"));
                            self.undefined(&path, Target::Value, thing, source);
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(Yaml::Sequence(items)) = service.get("ports") {
            for (i, item) in items.iter().enumerate() {
                let mut path = field(name, "ports");
                path.push(Seg::Idx(i));
                self.port(name, &path, item);
            }
        }
    }

    /// Reports `name` when the file does not define it.
    fn undefined(&mut self, at: &[Seg], target: Target, thing: Thing, name: &str) {
        let names = self.names;
        let known = names.get(thing);
        if self.open || name.contains('$') || thing.always.contains(&name) || known.iter().any(|defined| defined == name) {
            return;
        }
        let hint = match closest(name, known.iter().map(String::as_str)) {
            Some(near) => format!("did you mean `{near}`?"),
            None => format!("define it under `{}`, or remove it here", thing.section),
        };
        let message = format!("no {} named `{name}` is defined", thing.what);
        self.issues.push(Issue::new(at, target, Level::Error, message).hint(hint));
    }

    fn port(&mut self, service: &str, at: &[Seg], item: &Yaml) {
        let Some(port) = Port::of(item) else { return };
        for text in [port.host.as_deref(), port.target.as_deref()].into_iter().flatten() {
            if let Err(problem) = check_port(text) {
                self.issues.push(Issue::new(at, Target::Value, Level::Error, problem));
                return;
            }
        }
        // A range, or a port that Docker picks, cannot clash.
        let Some(host) = port.host.as_deref().and_then(|text| text.parse::<u64>().ok()) else { return };
        let clash = self.ports.iter().find(|other| other.port == host && other.protocol == port.protocol && overlap(&other.ip, &port.ip));
        if let Some(other) = clash {
            let message = format!("host port {host}/{} is also published by `{}`", port.protocol, other.service);
            self.issues.push(Issue::new(at, Target::Value, Level::Warning, message).hint("a port of the host can go to one service"));
        }
        self.ports.push(Published { service: service.to_owned(), ip: port.ip, port: host, protocol: port.protocol });
    }
}

/// The service of a path such as `services.web.depends_on`, when the path ends in `tail`.
fn in_service<'a>(path: &'a str, tail: &str) -> Option<&'a str> {
    let service = path.strip_prefix("services.")?.strip_suffix(tail)?.strip_suffix('.')?;
    (!service.is_empty()).then_some(service)
}

/// Images that people start from, offered when the user asks for suggestions at an `image`.
const IMAGES: &[(&str, &str)] = &[
    ("nginx", "Web server and reverse proxy"),
    ("caddy", "Web server with automatic HTTPS"),
    ("traefik", "Reverse proxy and load balancer"),
    ("httpd", "Apache web server"),
    ("postgres", "PostgreSQL database"),
    ("mysql", "MySQL database"),
    ("mariadb", "MariaDB database"),
    ("mongo", "MongoDB database"),
    ("redis", "In-memory data store"),
    ("memcached", "In-memory cache"),
    ("rabbitmq", "Message broker"),
    ("adminer", "Web interface for databases"),
    ("node", "Node.js"),
    ("python", "Python"),
    ("golang", "Go"),
    ("eclipse-temurin", "Java (Temurin)"),
    ("alpine", "Minimal Linux"),
    ("ubuntu", "Ubuntu Linux"),
    ("busybox", "Small Linux tools"),
    ("grafana/grafana", "Dashboards"),
    ("prom/prometheus", "Metrics and alerts"),
];

struct ComposeSource {
    names: Names,
    explicit: bool,
}

impl ComposeSource {
    /// The names of this file that the field at `path` takes.
    fn refers_to(&self, path: &str) -> Option<Vec<(String, String)>> {
        let names = &self.names;
        let list = |found: &[String], doc: &str, not: &str| -> Vec<(String, String)> {
            found.iter().filter(|name| name.as_str() != not).map(|name| (name.clone(), doc.to_owned())).collect()
        };
        for tail in ["depends_on", "links", "volumes_from", "extends.service"] {
            if let Some(me) = in_service(path, tail) {
                return Some(list(&names.services, "A service of this file", me));
            }
        }
        if in_service(path, "networks").is_some() {
            let mut found = list(&names.networks, "A network of this file", "");
            if !found.iter().any(|(name, _)| name == "default") {
                found.push(("default".to_owned(), "The network that every service joins".to_owned()));
            }
            return Some(found);
        }
        for (tails, defined, doc) in [
            (["secrets", "secrets[].source"], &names.secrets, "A secret of this file"),
            (["configs", "configs[].source"], &names.configs, "A config of this file"),
        ] {
            if tails.iter().any(|tail| in_service(path, tail).is_some()) {
                return Some(list(defined, doc, ""));
            }
        }
        if in_service(path, "volumes[].source").is_some() {
            return Some(list(&names.volumes, "A named volume of this file", ""));
        }
        if self.explicit && in_service(path, "image").is_some() {
            return Some(IMAGES.iter().map(|(name, doc)| ((*name).to_owned(), (*doc).to_owned())).collect());
        }
        None
    }
}

impl Source for ComposeSource {
    fn root(&self) -> &'static [Field] {
        *FIELDS
    }

    fn values(&self, path: &str) -> Option<Vec<(String, String)>> {
        self.refers_to(path)
    }

    fn names(&self, path: &str) -> Vec<(String, String)> {
        self.refers_to(path).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that is right, with what a real one has: anchors aside, every kind of reference.
    const SHOP: &str = "\
name: shop
services:
  web:
    image: nginx:1.27
    ports:
      - \"8080:80\"
    depends_on:
      - api
    networks: [front]
  api:
    build: ./api
    environment:
      DB_URL: postgres://db/app
      DEBUG: true
    depends_on:
      db:
        condition: service_healthy
    networks: [front, back]
    secrets: [token]
    deploy:
      replicas: 2
  db:
    image: postgres:17
    ports:
      - \"127.0.0.1:5432:5432\"
      - \"5433-5435:5433-5435/udp\"
    volumes:
      - data:/var/lib/postgresql/data
      - ./init:/docker-entrypoint-initdb.d:ro
      - C:\\\\data:/win
      - type: volume
        source: data
        target: /more
    healthcheck:
      test: [\"CMD\", \"pg_isready\"]
      interval: 10s
networks:
  front: {}
  back:
    driver: bridge
volumes:
  data:
secrets:
  token:
    file: ./token.txt
";

    const BROKEN: &str = "\
services:
  web:
    imagee: nginx
    ports:
      - \"8080:80\"
      - \"99999:81\"
    depends_on: [db]
    networks: [back]
    volumes:
      - data:/x
      - ./src:/app
  cache:
    image: redis
    ports:
      - \"8080:6379\"
";

    fn problems(text: &str) -> Vec<(usize, Level, String)> {
        COMPOSE.validate(text).into_iter().map(|f| (f.line.unwrap_or(0), f.level, f.message)).collect()
    }

    fn on(text: &str, line: usize) -> Vec<String> {
        problems(text).into_iter().filter(|(l, _, _)| *l == line).map(|(_, _, message)| message).collect()
    }

    #[test]
    fn a_file_that_is_right_has_nothing_to_say() {
        assert_eq!(problems(SHOP), []);
        assert_eq!(problems(""), []);
        assert_eq!(problems("# nothing yet\n"), []);
    }

    #[test]
    fn the_specification_finds_what_is_wrong_with_a_field() {
        assert_eq!(on(BROKEN, 3), ["services.web.imagee: unknown field `imagee`"]);
        let found = COMPOSE.validate(BROKEN);
        let hint = found.iter().find(|f| f.line == Some(3)).and_then(|f| f.hint.clone());
        assert_eq!(hint.as_deref(), Some("did you mean `image`?"));
        assert_eq!(on("services:\n  web:\n    image: nginx\n    ports: 80\n", 4).len(), 1);
        assert_eq!(on("services:\n  web:\n    image: [a]\n", 3), ["services.web.image: expected text, found a list"]);
    }

    #[test]
    fn what_a_service_refers_to_has_to_be_in_the_file() {
        assert_eq!(on(BROKEN, 2), ["services.web: has neither `image` nor `build`"]);
        assert_eq!(on(BROKEN, 7), ["services.web.depends_on[0]: no service named `db` is defined"]);
        assert_eq!(on(BROKEN, 8), ["services.web.networks[0]: no network named `back` is defined"]);
        assert_eq!(on(BROKEN, 10), ["services.web.volumes[0]: no volume named `data` is defined"]);
        // A folder is not a volume, and a typo gets the name it was close to.
        assert_eq!(on(BROKEN, 11), Vec::<String>::new());
        let near = "services:\n  web:\n    image: x\n    depends_on: [databse]\n  database:\n    image: y\n";
        let found = COMPOSE.validate(near);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].hint.as_deref(), Some("did you mean `database`?"));
    }

    #[test]
    fn references_are_left_alone_where_another_file_may_hold_them() {
        let text = "include:\n  - other.yaml\nservices:\n  web:\n    image: x\n    depends_on: [db]\n    networks: [back]\n";
        assert_eq!(problems(text), []);
        let extended = "services:\n  web:\n    extends:\n      file: base.yaml\n      service: base\n";
        assert_eq!(problems(extended), []);
        let own = "services:\n  web:\n    extends:\n      service: base\n";
        assert_eq!(on(own, 4), ["services.web.extends.service: no service named `base` is defined"]);
    }

    #[test]
    fn a_service_cannot_wait_for_itself_or_mix_network_settings() {
        let text = "services:\n  web:\n    image: x\n    depends_on: [web]\n    network_mode: host\n    networks: [default]\n";
        assert_eq!(on(text, 4), ["services.web.depends_on[0]: a service cannot depend on itself"]);
        assert_eq!(on(text, 6), ["services.web.networks: cannot be combined with `network_mode`"]);
        let joined = "services:\n  web:\n    image: x\n    network_mode: service:proxy\n";
        assert_eq!(on(joined, 4), ["services.web.network_mode: no service named `proxy` is defined"]);
    }

    #[test]
    fn ports_have_to_be_ports_and_a_host_port_goes_to_one_service() {
        assert_eq!(on(BROKEN, 6), ["services.web.ports[1]: `99999` is not a port: ports are from 1 to 65535"]);
        let clash = problems(BROKEN).into_iter().find(|(line, _, _)| *line == 15).expect("the second 8080");
        assert_eq!(clash.1, Level::Warning);
        assert_eq!(clash.2, "services.cache.ports[0]: host port 8080/tcp is also published by `web`");
        // The same number on another protocol, another address, or as a range is no clash.
        let fine = "services:\n  a:\n    image: x\n    ports: [\"53:53/udp\", \"53:53/tcp\", \"127.0.0.1:81:80\", \"8000-8002:80\"]\n  b:\n    image: x\n    ports: [\"127.0.0.2:81:80\", \"8000-8002:81\"]\n";
        assert_eq!(problems(fine), []);
        let long = "services:\n  a:\n    image: x\n    ports:\n      - target: 80\n        published: 90\n      - target: 81\n        published: 90\n";
        assert_eq!(on(long, 7).len(), 1);
    }

    #[test]
    fn a_merge_key_brings_in_the_fields_of_its_anchor() {
        let text = "x-base: &base\n  restart: always\n  image: x\nservices:\n  web:\n    <<: *base\n    ports: [\"80:80\"]\n";
        assert_eq!(problems(text), []);
    }

    #[test]
    fn a_variable_stands_for_a_value_that_is_known_later() {
        let text = "services:\n  web:\n    image: \"nginx:${TAG:-1}\"\n    ports: [\"${PORT}:80\"]\n    volumes:\n      - ${DATA}:/data\n    deploy:\n      replicas: ${N}\n";
        assert_eq!(problems(text), []);
    }

    fn offered(marked: &str, explicit: bool) -> Vec<String> {
        let caret = marked.find('|').expect("a caret");
        let text = marked.replace('|', "");
        COMPOSE.complete(&text, caret, explicit).map(|c| c.items.into_iter().map(|i| i.label).collect()).unwrap_or_default()
    }

    #[test]
    fn names_are_offered_where_a_service_refers_to_another_thing() {
        let file = "services:\n  web:\n    image: nginx\n    depends_on:\n      - |\n  db:\n    image: postgres\n  cache:\n    image: redis\n";
        assert_eq!(offered(file, false), ["db", "cache"]);
        let networks = "services:\n  web:\n    networks:\n      - |\nnetworks:\n  front: {}\n  back: {}\n";
        assert_eq!(offered(networks, false), ["front", "back", "default"]);
        // A secret is written as a name or as a mapping: the names come first, then the keys of the mapping.
        let secrets = "services:\n  web:\n    secrets:\n      - |\nsecrets:\n  token:\n    file: t\n";
        assert_eq!(offered(secrets, false), ["token", "gid", "mode", "source", "target", "uid"]);
        assert_eq!(offered("services:\n  web:\n    secrets:\n      - t|\nsecrets:\n  token:\n    file: t\n", false), ["token", "target"]);
        let keys = "services:\n  web:\n    depends_on:\n      |\n  db:\n    image: x\n";
        assert_eq!(offered(keys, true), ["db"]);
    }

    #[test]
    fn the_names_of_a_file_are_found_while_it_is_not_valid() {
        let names = Names::scanned("services:\n  web:\n    depends_on: [\n  db:\n    image: x\n# a: b\nnetworks:\n  front:\n");
        assert_eq!(names.services, ["web", "db"]);
        assert_eq!(names.networks, ["front"]);
        assert!(names.volumes.is_empty());
    }

    #[test]
    fn keys_and_choices_come_from_the_specification() {
        assert!(offered("services:\n  web:\n    ima|", false).contains(&"image".to_owned()));
        let restart = offered("services:\n  web:\n    restart: |", false);
        assert_eq!(restart, ["no", "always", "on-failure", "unless-stopped"]);
        assert!(offered("ser|", false).contains(&"services".to_owned()));
        // Images are offered on request only: they are a starting point, not what the field takes.
        assert_eq!(offered("services:\n  web:\n    image: |", false), Vec::<String>::new());
        assert!(offered("services:\n  web:\n    image: |", true).contains(&"postgres".to_owned()));
    }
}

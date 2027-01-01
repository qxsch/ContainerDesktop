//! Demo data for the Identities page.

use crate::demo::{arg_str, emit, ok};
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;

const PROD: &str = "Contoso Production (6f1c2d3e-…) - marco@contoso.com";
const DEV: &str = "Contoso Dev/Test (0b9a8c7d-…) - marco@contoso.com";
const TENANT: &str = "72f988bf-0000-4000-8000-000000000000";

struct State {
    identities: Vec<Identity>,
    assigned: HashMap<String, String>,
    requests: Vec<TokenRequestEntry>,
    next: u32,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn identity(id: &str, name: &str, client_id: &str, context: &str, app_created: bool, days_left: i64) -> Identity {
    Identity {
        id: id.into(),
        name: name.into(),
        tenant: TENANT.into(),
        client_id: client_id.into(),
        object_id: format!("obj-{client_id}"),
        app_created,
        context: context.into(),
        key_id: "demo-key".into(),
        expires: now() + days_left * 86_400,
        problem: None,
    }
}

fn running() -> Vec<ContainerSummary> {
    crate::demo::with(|d| d.containers.iter().filter(|c| c.is_running()).cloned().collect())
}

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let state = s.get_or_insert_with(|| {
            let names: Vec<String> = running().into_iter().map(|c| c.name).collect();
            let assigned = names.iter().take(2).cloned().zip(["1".to_string(), "2".to_string()]).collect();
            let request = |ago: i64, i: usize, identity: &str, resource: &str, status: u16, detail: &str| TokenRequestEntry {
                time: now() - ago,
                container: names.get(i).cloned().unwrap_or_default(),
                identity: identity.into(),
                resource: resource.into(),
                status,
                detail: detail.into(),
            };
            State {
                identities: vec![
                    identity("1", "storage-reader", "3b7c9a10-5d2e-4f6a-9b1c-0e4d8f2a6c11", PROD, true, 23),
                    identity("2", "keyvault-dev", "9f24e6b8-1a03-4c7d-8e59-6b2f0d4a7c93", DEV, false, 9),
                ],
                requests: vec![
                    request(40, 0, "storage-reader", "https://storage.azure.com/", 200, "Token issued"),
                    request(320, 1, "keyvault-dev", "https://vault.azure.net", 200, "Token issued"),
                    request(900, 2, "", "https://management.azure.com/", 400, "Identity not found"),
                ],
                assigned,
                next: 3,
            }
        });
        f(state)
    })
}

fn status() -> IdentitiesStatus {
    let containers = running();
    with(|s| IdentitiesStatus {
        identities: s.identities.clone(),
        endpoint: if containers.iter().any(|c| s.assigned.contains_key(&c.name)) { EndpointState::Listening } else { EndpointState::Off },
        containers: containers
            .iter()
            .enumerate()
            .map(|(i, c)| IdentityContainer {
                name: c.name.clone(),
                id: c.id.clone(),
                image: c.image.clone(),
                running: true,
                ips: vec![format!("172.{}.0.{}", 18 + i % 3, i + 2)],
                assignable: true,
                identity: s.assigned.get(&c.name).cloned(),
            })
            .collect(),
        requests: s.requests.clone(),
    })
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    let id = arg_str(args, "id");
    let done = match cmd {
        "identities_status" => return ok(status()),
        "identity_applications" => {
            let search = arg_str(args, "search").to_lowercase();
            let apps = [
                ("ci-pipeline", "c1d2e3f4-1111-4000-8000-000000000001"),
                ("data-ingest", "c1d2e3f4-2222-4000-8000-000000000002"),
                ("local-dev-marco", "c1d2e3f4-3333-4000-8000-000000000003"),
            ];
            return ok(apps
                .iter()
                .filter(|(n, c)| n.starts_with(&search) || *c == search)
                .map(|(n, c)| AzApplication { client_id: (*c).into(), display_name: (*n).into() })
                .collect::<Vec<_>>());
        }
        "identity_create" => {
            let request: NewIdentity = serde_json::from_value(args["request"].clone()).map_err(|e| e.to_string())?;
            let (name, client_id, context, app_created) = match request {
                NewIdentity::NewServicePrincipal { name, context, .. } => (name, None, context, true),
                NewIdentity::ExistingServicePrincipal { name, client_id, context } => (name, Some(client_id), context, false),
            };
            let created = with(|s| {
                if s.identities.iter().any(|i| i.name.eq_ignore_ascii_case(&name)) {
                    return Err(format!("There is already an identity called {name}"));
                }
                let n = s.next;
                s.next += 1;
                let client_id = client_id.unwrap_or_else(|| format!("d4e5f6a7-0000-4000-8000-{n:012}"));
                let created = identity(&n.to_string(), &name, &client_id, &context, app_created, 30);
                s.identities.push(created.clone());
                Ok(created)
            })?;
            emit(events::IDENTITIES, &());
            return ok(created);
        }
        "identity_delete" => with(|s| {
            s.identities.retain(|i| i.id != id);
            s.assigned.retain(|_, i| *i != id);
        }),
        "identity_renew" => with(|s| {
            if let Some(i) = s.identities.iter_mut().find(|i| i.id == id) {
                i.expires = now() + 30 * 86_400;
                i.problem = None;
            }
        }),
        "identity_assign" => {
            let container = arg_str(args, "container");
            let identity = args["identity"].as_str().map(str::to_string);
            with(|s| match identity {
                Some(identity) => {
                    s.assigned.insert(container, identity);
                }
                None => {
                    s.assigned.remove(&container);
                }
            })
        }
        _ => return Err(format!("Unknown command {cmd}")),
    };
    emit(events::IDENTITIES, &());
    ok(done)
}

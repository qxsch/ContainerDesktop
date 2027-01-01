//! The desktop's view of the credentials that sandbox rules name. It asks `cdsbx` for everything, so the page and the
//! command line check what they write the same way. Nothing here returns a secret.
use super::*;
use cd_models::sandbox::{
    CredentialAction, CredentialItem, CredentialSuggestion, CredentialTest, Credentials, ProviderItem,
};
use cdsbx::credentials::{
    inventory::{Index, Place},
    manage::notes,
    Book, Listing, Origin, State,
};

fn origin(origin: Origin) -> String {
    match origin {
        Origin::Builtin => "builtin",
        Origin::File => "file",
    }
    .into()
}

fn state(state: State) -> String {
    match state {
        State::Ready => "ready",
        State::Missing => "missing",
        State::Unchecked => "unchecked",
        State::Invalid => "invalid",
        State::Error => "error",
    }
    .into()
}

/// What the host offers, each credential with the profiles and sandboxes that name it. Nothing is run.
fn offered(book: &Book, index: &Index) -> Credentials {
    let Listing {
        broken,
        credentials,
        providers,
        problems,
    } = book.list();
    Credentials {
        broken,
        credentials: credentials
            .into_iter()
            .map(|c| {
                let mut used_by: Vec<String> = index.uses(&c.name).iter().map(|u| u.place.to_string()).collect();
                used_by.sort();
                used_by.dedup();
                CredentialItem {
                    name: c.name,
                    origin: origin(c.origin),
                    description: c.description,
                    source: c.source,
                    detail: c.detail,
                    auth: c.auth,
                    scopes: c.scopes,
                    expires: c.expires,
                    state: state(c.state),
                    note: c.note,
                    used_by,
                }
            })
            .collect(),
        providers: providers
            .into_iter()
            .map(|p| ProviderItem {
                name: p.name,
                origin: origin(p.origin),
                description: p.description,
                command: p.command,
                parameters: p.parameters,
                format: p.format,
                auth: p.auth,
                ttl: p.ttl,
                scopes: p.scopes,
                installed: p.installed,
                setup: p.setup,
                replaces_builtin: p.replaces_builtin,
            })
            .collect(),
        problems,
        folder: folder(book),
        ..Credentials::default()
    }
}

fn folder(book: &Book) -> String {
    book.root().map(|p| p.display().to_string()).unwrap_or_default()
}

impl Broker {
    /// Everything the credentials page and the rule editors ask of the host. Asking a credential for its secret can run
    /// a program, so callers keep this off the UI thread.
    pub fn credentials(&self, cmd: CredentialAction) -> Result<Credentials> {
        let host = self.host()?;
        let book = host.credentials();
        // What changed, as the page shows it afterwards.
        let after = |text: bool, warnings: Vec<String>| -> Result<Credentials> {
            let mut now = offered(&book, &Index::scan(&host));
            if text {
                now.text = book.text()?;
            }
            now.warnings = warnings;
            Ok(now)
        };
        match cmd {
            CredentialAction::List => after(false, Vec::new()),
            CredentialAction::Text => Ok(Credentials {
                text: book.text()?,
                folder: folder(&book),
                ..Credentials::default()
            }),
            CredentialAction::Save { text } => {
                let report = book.save_text(&text)?;
                after(true, notes(&report))
            }
            CredentialAction::Define { name, yaml, replace } => {
                let defined = book.registry().credentials.get(&name).is_some_and(|c| c.origin == Origin::File);
                ensure!(replace || !defined, "a credential named {name} is already defined");
                let report = book.define_yaml(&name, &yaml, replace)?;
                after(true, notes(&report))
            }
            CredentialAction::Set { name, secret } => {
                book.set_secret(&name, &secret.0)?;
                after(false, Vec::new())
            }
            CredentialAction::Clear { name } => {
                let had = book.clear_secret(&name)?;
                after(
                    false,
                    if had { Vec::new() } else { vec![format!("{name} had no stored secret")] },
                )
            }
            CredentialAction::Test { name } => {
                let test = book.test(&name);
                Ok(Credentials {
                    test: Some(CredentialTest {
                        name: test.name,
                        ok: test.ok,
                        message: test.message,
                        expires_in: test.expires_in,
                        headers: test.headers,
                    }),
                    ..Credentials::default()
                })
            }
            CredentialAction::Remove { name, keep_secret } => {
                book.remove(&name, keep_secret)?;
                after(true, Vec::new())
            }
            CredentialAction::ProviderText { name } => Ok(Credentials {
                text: book.provider_text(&name)?,
                folder: folder(&book),
                ..Credentials::default()
            }),
            CredentialAction::SaveProvider { name, text } => {
                let create = name.is_none();
                let name = match name {
                    Some(name) => name,
                    None => Book::provider_named(&text)?,
                };
                let report = book.save_provider(&name, &text, create)?;
                after(false, notes(&report))
            }
            CredentialAction::RemoveProvider { name } => {
                let left = book.remove_provider(&name)?;
                let warnings = left
                    .iter()
                    .map(|credential| format!("{credential} has no provider now: it gets no secret until `{name}` is defined again"))
                    .collect();
                after(false, warnings)
            }
            CredentialAction::Suggest { profile, here } => {
                let mut index = Index::scan(&host);
                if let Some(profile) = profile {
                    index = index.without(&Place::profile(&profile));
                }
                Ok(Credentials {
                    suggestions: index
                        .suggest(&book, &here)
                        .into_iter()
                        .map(|s| CredentialSuggestion {
                            name: s.name,
                            here: s.here,
                            used_by: s.used_by,
                            origin: s.origin.map(origin),
                            description: s.description,
                        })
                        .collect(),
                    ..Credentials::default()
                })
            }
        }
    }
}

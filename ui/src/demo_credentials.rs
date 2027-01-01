//! Demo credentials: what the host of the preview offers, and every action of the Credentials page, kept in memory.
//! Nothing here holds a secret; a stored one is only remembered as being there.

use crate::demo::ok;
use cd_models::sandbox::*;
use cdsbx_spec::credential::{self, Auth, Grant, Grants, Source};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

const FOLDER: &str = r"C:\Users\demo\AppData\Local\cdsbx";

/// The built-in provider: the file cdsbx ships.
const GH: &str = include_str!("../../crates/cdsbx/src/credentials/builtin/gh.yaml");

/// The programs that this demo computer has.
const INSTALLED: [&str; 1] = ["gh"];

const BODY: &str = "version: 1
kind: Credentials
credentials:
  model-api:
    description: The platform team's model API
    scopes:
      - POST https://api.example.org/v1/chat
    expires: 2027-03-01
  registry:
    description: The CI system's container registry
    env: REGISTRY_TOKEN
    auth:
      basic: ci
    scopes:
      - GET|POST https://registry.example.org/v2/**
  azure:
    description: Azure management, through the Az PowerShell login
    provider: azure
";

/// The one provider file that the demo starts with.
const AZURE: &str = "version: 1
kind: CredentialProvider
name: azure
description: An Azure access token from Az PowerShell.
command:
  - pwsh
  - -NoLogo
  - -NoProfile
  - -NonInteractive
  - -Command
  - |
    $t = Get-AzAccessToken -ResourceUrl '{resource}'
    $token = if ($t.Token -is [securestring]) { [System.Net.NetworkCredential]::new('', $t.Token).Password } else { $t.Token }
    @{ version = 1; token = $token; expiresIn = [int]($t.ExpiresOn - [DateTimeOffset]::UtcNow).TotalSeconds } | ConvertTo-Json -Compress
parameters:
  resource: https://management.azure.com/
format: json
scopes:
  - GET https://management.azure.com/**
check: [pwsh, -NoLogo, -NoProfile, -NonInteractive, -Command, 'if (Get-AzContext) { exit 0 } else { exit 1 }']
setup: Run `Install-Module Az.Accounts`, then `Connect-AzAccount`.
";

fn header() -> String {
    format!("# yaml-language-server: $schema={}\n", cdsbx_spec::schema::schema_url("credentials"))
}

fn provider_header() -> String {
    format!("# yaml-language-server: $schema={}\n", cdsbx_spec::schema::schema_url("provider"))
}

struct Demo {
    text: String,
    /// The credentials whose secret is in the credential store.
    stored: BTreeSet<String>,
    /// What `providers/NAME.yaml` holds, by name.
    files: BTreeMap<String, String>,
}

thread_local! { static DEMO: RefCell<Demo> = RefCell::new(Demo::new()); }

struct Entry {
    grant: Grant,
    origin: &'static str,
}

/// A provider file as the host lists it, or what is wrong with it.
fn provider_item(origin: &str, text: &str) -> Result<ProviderItem, String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| format!("not valid YAML: {e}"))?;
    if let Some(error) = credential::check_provider(&doc).first_error() {
        return Err(error.text());
    }
    let p: credential::Provider = serde_yaml::from_value(doc).map_err(|e| e.to_string())?;
    let installed = p.command.first().is_some_and(|program| INSTALLED.contains(&program.as_str()));
    Ok(ProviderItem {
        name: p.name,
        origin: origin.into(),
        description: p.description,
        command: p.command,
        parameters: p.parameters,
        format: if p.format.unwrap_or_default() == credential::Format::Json { "json" } else { "text" }.into(),
        auth: p.auth.unwrap_or_default().describe(),
        ttl: p.ttl.unwrap_or_else(|| "5m".into()),
        scopes: p.scopes,
        installed,
        setup: p.setup,
        replaces_builtin: false,
    })
}

/// The providers the host offers, and the files that cannot be used. A file takes the place of a built-in provider of
/// its name.
fn providers(files: &BTreeMap<String, String>) -> (Vec<ProviderItem>, BTreeMap<String, String>) {
    let mut all: BTreeMap<String, ProviderItem> = BTreeMap::new();
    let mut problems = BTreeMap::new();
    if let Ok(builtin) = provider_item("builtin", GH) {
        all.insert(builtin.name.clone(), builtin);
    }
    for (name, text) in files {
        match provider_item("file", text) {
            Ok(mut provider) => {
                provider.replaces_builtin = all.get(&provider.name).is_some_and(|p| p.origin == "builtin");
                all.insert(provider.name.clone(), provider);
            }
            Err(why) => {
                problems.insert(format!("{name}.yaml"), why);
            }
        }
    }
    (all.into_values().collect(), problems)
}

/// The `name:` a provider gives itself.
fn provider_named(text: &str) -> Result<String, String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(text).map_err(|e| format!("not valid YAML: {e}"))?;
    doc.get("name").and_then(|name| name.as_str()).map(str::to_owned).ok_or_else(|| "the provider has no `name:`".to_owned())
}

fn builtin() -> Entry {
    Entry {
        grant: Grant {
            description: Some("GitHub, through the GitHub CLI login (`gh auth login`).".into()),
            provider: Some("gh".into()),
            ..Grant::default()
        },
        origin: "builtin",
    }
}

/// Everything the host defines: the built-in credentials, and what the file says on top of them.
fn entries(text: &str) -> Result<BTreeMap<String, Entry>, String> {
    let file: Grants = serde_yaml::from_str(text).map_err(|e| format!("not valid YAML: {e}"))?;
    let mut all = BTreeMap::from([("github".to_owned(), builtin())]);
    all.extend(file.credentials.into_iter().map(|(name, grant)| (name, Entry { grant, origin: "file" })));
    Ok(all)
}

fn scopes_of(grant: &Grant, providers: &[ProviderItem]) -> Vec<String> {
    if !grant.scopes.is_empty() {
        return grant.scopes.clone();
    }
    let provider = grant.provider.as_deref().unwrap_or_default();
    providers.iter().find(|p| p.name == provider).map(|p| p.scopes.clone()).unwrap_or_default()
}

/// Where the secret comes from, whether it can be had, and what to say when it cannot.
fn readiness(name: &str, grant: &Grant, stored: &BTreeSet<String>, providers: &[ProviderItem]) -> (&'static str, String, &'static str, Option<String>) {
    match grant.source() {
        Ok(Source::Stored) if stored.contains(name) => ("stored", format!("credential store cdsbx:{name}"), "ready", None),
        Ok(Source::Stored) => ("stored", format!("credential store cdsbx:{name}"), "missing", Some(format!("store it with `cdsbx credential set {name}`"))),
        Ok(Source::Env(var)) => (
            "env",
            format!("env {var}"),
            "missing",
            Some(format!("set the environment variable {var} for the process that runs the sandbox")),
        ),
        Ok(Source::Provider(provider)) => match providers.iter().find(|p| p.name == provider) {
            Some(p) if !p.installed => {
                let setup = p.setup.as_ref().map(|s| format!("; {s}")).unwrap_or_default();
                ("provider", format!("provider {provider}"), "missing", Some(format!("`{}` is not installed or not on the PATH{setup}", p.command[0])))
            }
            Some(_) => ("provider", format!("provider {provider}"), "unchecked", Some(format!("not asked yet; `cdsbx credential test {name}` asks the program"))),
            None => ("", String::new(), "invalid", Some(format!("no provider is named `{provider}`"))),
        },
        Ok(Source::Command(command)) => (
            "command",
            format!("command {}", command.first().map_or("", String::as_str)),
            "unchecked",
            Some(format!("not asked yet; `cdsbx credential test {name}` asks the program")),
        ),
        Err(why) => ("", String::new(), "invalid", Some(why)),
    }
}

fn item(name: &str, entry: &Entry, stored: &BTreeSet<String>, used: &BTreeMap<String, Vec<String>>, providers: &[ProviderItem]) -> CredentialItem {
    let (source, detail, state, note) = readiness(name, &entry.grant, stored, providers);
    let mut used_by = used.get(name).cloned().unwrap_or_default();
    used_by.sort();
    used_by.dedup();
    CredentialItem {
        name: name.to_owned(),
        origin: entry.origin.into(),
        description: entry.grant.description.clone().unwrap_or_default(),
        source: source.into(),
        detail,
        auth: entry.grant.auth().describe(),
        scopes: scopes_of(&entry.grant, providers),
        expires: entry.grant.expires.clone(),
        state: state.into(),
        note,
        used_by,
    }
}

/// The profiles of the demo that name each credential, except `skip`.
fn used(skip: Option<&str>) -> BTreeMap<String, Vec<String>> {
    let mut used: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (profile, text) in crate::demo_sandboxes::profile_options() {
        if skip == Some(profile.as_str()) {
            continue;
        }
        for name in crate::credentials::named_in(&text) {
            used.entry(name).or_default().push(format!("profile {profile}"));
        }
    }
    used
}

impl Demo {
    fn new() -> Self {
        Self {
            text: format!("{}{BODY}", header()),
            stored: BTreeSet::from(["model-api".to_owned()]),
            files: BTreeMap::from([("azure".to_owned(), format!("{}{AZURE}", provider_header()))]),
        }
    }

    fn list(&self, used: &BTreeMap<String, Vec<String>>, with_text: bool, warnings: Vec<String>) -> Result<Credentials, String> {
        let entries = entries(&self.text)?;
        let (providers, problems) = providers(&self.files);
        Ok(Credentials {
            credentials: entries.iter().map(|(name, entry)| item(name, entry, &self.stored, used, &providers)).collect(),
            providers,
            problems,
            folder: FOLDER.into(),
            text: if with_text { self.text.clone() } else { String::new() },
            warnings,
            ..Credentials::default()
        })
    }

    /// What `providers/NAME.yaml` holds, or for a built-in provider what it is defined by.
    fn provider_text(&self, name: &str) -> Result<String, String> {
        credential::check_name(name)?;
        if let Some(text) = self.files.get(name) {
            return Ok(text.clone());
        }
        if name == "gh" {
            return Ok(format!("{}{GH}", provider_header()));
        }
        Err(format!("no provider is named `{name}`"))
    }

    /// Writes a provider file, like the host. With a name it changes that provider's file; without, the text names a new
    /// provider, and one that has a file already is refused.
    fn save_provider(&mut self, name: Option<String>, text: String) -> Result<Vec<String>, String> {
        let create = name.is_none();
        let name = match name {
            Some(name) => name,
            None => provider_named(&text)?,
        };
        credential::check_name(&name)?;
        if text.len() > 64 * 1024 {
            return Err("a provider file is larger than 64 KiB".into());
        }
        let doc: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|e| format!("not valid YAML: {e}"))?;
        let mut report = credential::check_provider(&doc);
        if let Some(error) = report.first_error() {
            return Err(error.text());
        }
        let said = provider_named(&text)?;
        if said != name {
            return Err(format!("this is providers/{name}.yaml, so it says `name: {name}`, not `name: {said}`; to rename a provider, create the new one and remove this one"));
        }
        let exists = self.files.contains_key(&name);
        if create && exists {
            return Err(format!("providers/{name}.yaml exists already; edit it instead"));
        }
        if !exists {
            if self.files.len() >= 64 {
                return Err("at most 64 provider files".into());
            }
            if name == "gh" {
                report.warning(
                    "replaces-builtin",
                    "name",
                    format!("`{name}` takes the place of the built-in provider of that name; removing the file brings the built-in one back"),
                );
            }
        }
        let notes = report.items.iter().map(|d| d.text()).collect();
        self.files.insert(name, text);
        Ok(notes)
    }

    /// Takes a provider file away, like the host. What comes back are the credentials that are left without a provider.
    fn remove_provider(&mut self, name: &str) -> Result<Vec<String>, String> {
        credential::check_name(name)?;
        if self.files.remove(name).is_none() {
            return Err(if name == "gh" {
                format!("provider `{name}` is built in; there is no providers/{name}.yaml to remove")
            } else {
                format!("there is no providers/{name}.yaml")
            });
        }
        let (left, _) = providers(&self.files);
        if left.iter().any(|p| p.name == name) {
            return Ok(Vec::new());
        }
        Ok(entries(&self.text)?
            .into_iter()
            .filter(|(_, entry)| entry.grant.provider.as_deref() == Some(name))
            .map(|(credential, _)| format!("{credential} has no provider now: it gets no secret until `{name}` is defined again"))
            .collect())
    }

    /// Replaces the file, like the host: the text must have no errors. What it has to say besides comes back.
    fn write(&mut self, text: String) -> Result<Vec<String>, String> {
        let doc: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|e| format!("not valid YAML: {e}"))?;
        let report = credential::check_grants(&doc);
        if let Some(error) = report.first_error() {
            return Err(error.text());
        }
        let notes = report.items.iter().map(|d| d.text()).collect();
        self.text = text;
        Ok(notes)
    }

    fn define(&mut self, name: &str, yaml: &str, replace: bool) -> Result<Vec<String>, String> {
        credential::check_name(name)?;
        let grant: Grant = if yaml.trim().is_empty() {
            Grant::default()
        } else {
            serde_yaml::from_str(yaml).map_err(|e| format!("the credential is not valid YAML for a credential: {e}"))?
        };
        let mut grants: Grants = serde_yaml::from_str(&self.text).map_err(|e| format!("not valid YAML: {e}"))?;
        if !replace && grants.credentials.contains_key(name) {
            return Err(format!("a credential named {name} is already defined"));
        }
        if grants.credentials.len() >= credential::MAX_CREDENTIALS && !grants.credentials.contains_key(name) {
            return Err(format!("at most {} credentials", credential::MAX_CREDENTIALS));
        }
        grants.credentials.insert(name.to_owned(), grant);
        let text = format!("{}{}", header(), serde_yaml::to_string(&grants).map_err(|e| e.to_string())?);
        self.write(text)
    }

    fn entry(&self, name: &str) -> Result<Entry, String> {
        entries(&self.text)?.remove(name).ok_or_else(|| format!("no credential is named `{name}`"))
    }

    fn set(&mut self, name: &str, secret: &str) -> Result<(), String> {
        let entry = self.entry(name)?;
        let (_, detail, _, _) = readiness(name, &entry.grant, &self.stored, &providers(&self.files).0);
        if entry.grant.source() != Ok(Source::Stored) {
            return Err(format!("credential `{name}` gets its secret from {detail}; there is nothing to store"));
        }
        let secret = secret.trim_end_matches(['\r', '\n']);
        if secret.is_empty() {
            return Err("the secret is empty".into());
        }
        let basic = matches!(entry.grant.auth(), Auth::Basic(_));
        let printable = |b: u8| if basic { (0x20..0x7f).contains(&b) } else { b.is_ascii_graphic() };
        if !secret.bytes().all(printable) {
            return Err(format!("a secret is printable ASCII on one line{}", if basic { "" } else { ", without spaces" }));
        }
        self.stored.insert(name.to_owned());
        Ok(())
    }

    fn clear(&mut self, name: &str) -> Result<Vec<String>, String> {
        credential::check_name(name)?;
        Ok(if self.stored.remove(name) { Vec::new() } else { vec![format!("{name} had no stored secret")] })
    }

    fn test(&self, name: &str) -> CredentialTest {
        let failed = |message: String| CredentialTest { name: name.into(), ok: false, message, ..CredentialTest::default() };
        let entry = match self.entry(name) {
            Ok(entry) => entry,
            Err(message) => return failed(message),
        };
        let (source, detail, state, _) = readiness(name, &entry.grant, &self.stored, &providers(&self.files).0);
        match (source, state) {
            ("stored", "missing") => return failed(format!("credential `{name}` has no secret: store it with `cdsbx credential set {name}`")),
            ("env", _) => return failed(format!("credential `{name}` has no secret: set the environment variable for the process that runs the sandbox")),
            ("provider", "missing") => return failed(format!("credential `{name}`: {detail} is not installed")),
            ("", _) => return failed(format!("credential `{name}` cannot be used")),
            _ => {}
        }
        let auth = entry.grant.auth();
        let headers = match &auth {
            Auth::Header { name, .. } => vec![name.clone()],
            _ => vec!["Authorization".to_owned()],
        };
        CredentialTest {
            name: name.into(),
            ok: true,
            message: format!("a secret was found and would be sent as {}; it is not checked with the service", auth.describe()),
            expires_in: (source == "provider").then_some(300),
            headers,
        }
    }

    fn remove(&mut self, name: &str, keep_secret: bool) -> Result<(), String> {
        credential::check_name(name)?;
        let mut grants: Grants = serde_yaml::from_str(&self.text).map_err(|e| format!("not valid YAML: {e}"))?;
        let defined = grants.credentials.remove(name).is_some();
        if defined {
            self.text = format!("{}{}", header(), serde_yaml::to_string(&grants).map_err(|e| e.to_string())?);
        }
        let secret = !keep_secret && self.stored.remove(name);
        if !defined && !secret {
            return Err(if entries(&self.text)?.contains_key(name) {
                format!("credential `{name}` is built in; there is nothing of it in credentials.yaml to remove")
            } else {
                format!("no credential is named `{name}`")
            });
        }
        Ok(())
    }

    fn suggest(&self, used: &BTreeMap<String, Vec<String>>, here: &[String]) -> Result<Vec<CredentialSuggestion>, String> {
        let entries = entries(&self.text)?;
        let mut names: BTreeSet<&str> = used.keys().map(String::as_str).collect();
        names.extend(entries.keys().map(String::as_str));
        names.extend(here.iter().map(String::as_str).filter(|n| credential::check_name(n).is_ok()));
        let mut list: Vec<CredentialSuggestion> = names
            .into_iter()
            .map(|name| {
                let mut used_by = used.get(name).cloned().unwrap_or_default();
                used_by.sort();
                used_by.dedup();
                let entry = entries.get(name);
                CredentialSuggestion {
                    name: name.to_owned(),
                    here: here.iter().any(|h| h == name),
                    used_by,
                    origin: entry.map(|e| e.origin.to_owned()),
                    description: entry.and_then(|e| e.grant.description.clone()).unwrap_or_default(),
                }
            })
            .collect();
        list.sort_by(|a, b| b.here.cmp(&a.here).then(b.used_by.len().cmp(&a.used_by.len())).then(a.name.cmp(&b.name)));
        Ok(list)
    }
}

pub fn handle(args: Value) -> Result<String, String> {
    let action: CredentialAction = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
    DEMO.with_borrow_mut(|d| {
        match action {
            CredentialAction::List => return ok(d.list(&used(None), false, Vec::new())?),
            CredentialAction::Text => return ok(Credentials { text: d.text.clone(), folder: FOLDER.into(), ..Credentials::default() }),
            CredentialAction::ProviderText { name } => {
                return ok(Credentials { text: d.provider_text(&name)?, folder: FOLDER.into(), ..Credentials::default() })
            }
            CredentialAction::Test { name } => return ok(Credentials { test: Some(d.test(&name)), ..Credentials::default() }),
            CredentialAction::Suggest { profile, here } => {
                return ok(Credentials { suggestions: d.suggest(&used(profile.as_deref()), &here)?, ..Credentials::default() })
            }
            _ => {}
        }
        let (with_text, warnings) = match action {
            CredentialAction::Save { text } => (true, d.write(text)?),
            CredentialAction::Define { name, yaml, replace } => (true, d.define(&name, &yaml, replace)?),
            CredentialAction::Set { name, secret } => {
                d.set(&name, &secret.0)?;
                (false, Vec::new())
            }
            CredentialAction::Clear { name } => (false, d.clear(&name)?),
            CredentialAction::Remove { name, keep_secret } => {
                d.remove(&name, keep_secret)?;
                (true, Vec::new())
            }
            CredentialAction::SaveProvider { name, text } => (false, d.save_provider(name, text)?),
            CredentialAction::RemoveProvider { name } => (false, d.remove_provider(&name)?),
            _ => unreachable!("answered above"),
        };
        ok(d.list(&used(None), with_text, warnings)?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> BTreeMap<String, Vec<String>> {
        BTreeMap::new()
    }

    fn row(d: &Demo, name: &str) -> CredentialItem {
        d.list(&none(), false, Vec::new()).unwrap().credentials.into_iter().find(|c| c.name == name).unwrap_or_else(|| panic!("{name}"))
    }

    #[test]
    fn the_host_of_the_preview_offers_github_built_in_and_what_the_file_defines() {
        let d = Demo::new();
        let all = d.list(&none(), true, Vec::new()).unwrap();
        let names: Vec<_> = all.credentials.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["azure", "github", "model-api", "registry"]);
        assert!(all.text.starts_with("# yaml-language-server: $schema="), "{}", all.text);
        let github = row(&d, "github");
        assert_eq!((github.origin.as_str(), github.source.as_str(), github.detail.as_str(), github.state.as_str()), ("builtin", "provider", "provider gh", "unchecked"));
        assert_eq!(github.scopes, ["https://api.github.com/**", "https://uploads.github.com/**"], "the provider's scopes apply");
        let model = row(&d, "model-api");
        assert_eq!((model.source.as_str(), model.state.as_str(), model.expires.as_deref()), ("stored", "ready", Some("2027-03-01")));
        let registry = row(&d, "registry");
        assert_eq!((registry.state.as_str(), registry.auth.as_str()), ("missing", "basic (user ci)"));
        assert!(registry.note.unwrap().contains("REGISTRY_TOKEN"));
        let azure = row(&d, "azure");
        assert_eq!(azure.state, "missing");
        assert!(azure.note.unwrap().contains("`pwsh` is not installed"), "the provider's program is not on this computer");
        assert_eq!(azure.scopes, ["GET https://management.azure.com/**"], "the provider's file brings the scopes");
    }

    #[test]
    fn provider_files_are_listed_created_changed_and_removed_like_on_the_host() {
        let mut d = Demo::new();
        let listed = d.list(&none(), false, Vec::new()).unwrap();
        let names: Vec<_> = listed.providers.iter().map(|p| (p.name.as_str(), p.origin.as_str(), p.installed)).collect();
        assert_eq!(names, [("azure", "file", false), ("gh", "builtin", true)]);
        assert!(listed.providers[0].command.iter().any(|w| w.contains('\n')), "a script is one word of the command");

        let starter = credential::provider_skeleton("acme");
        assert!(d.save_provider(None, starter.clone()).unwrap().is_empty(), "the starting point has nothing to say");
        assert!(d.save_provider(None, starter.clone()).unwrap_err().contains("exists already"));
        assert_eq!(d.provider_text("acme").unwrap(), starter);
        assert!(d.save_provider(Some("acme".into()), starter.replace("name: acme", "name: other")).unwrap_err().contains("not `name: other`"));
        assert!(d.save_provider(Some("acme".into()), starter.replace("version: 1", "version: 9")).is_err());
        assert!(d.provider_text("nope").unwrap_err().contains("no provider is named"));

        // A built-in provider is read as the file that replaces it, and that is said out loud.
        let builtin = d.provider_text("gh").unwrap();
        assert!(builtin.contains("name: gh"));
        let notes = d.save_provider(Some("gh".into()), builtin).unwrap();
        assert!(notes.iter().any(|n| n.contains("built-in provider")), "{notes:?}");
        let listed = d.list(&none(), false, Vec::new()).unwrap();
        assert!(listed.providers.iter().any(|p| p.name == "gh" && p.origin == "file" && p.replaces_builtin));
        assert_eq!(d.remove_provider("gh").unwrap(), Vec::<String>::new(), "the built-in provider is back");
        assert!(d.remove_provider("gh").unwrap_err().contains("built in"));

        // A credential is left without a provider when the provider goes, and a broken file is listed apart.
        assert_eq!(d.remove_provider("azure").unwrap(), ["azure has no provider now: it gets no secret until `azure` is defined again"]);
        assert_eq!(row(&d, "azure").state, "invalid");
        d.files.insert("broken".into(), "version: 1\nkind: CredentialProvider\nname: broken\n".into());
        let listed = d.list(&none(), false, Vec::new()).unwrap();
        assert!(listed.problems["broken.yaml"].contains("command"), "{:?}", listed.problems);
        assert_eq!(d.provider_text("broken").unwrap().lines().count(), 3, "a broken file can still be read to be repaired");
    }

    #[test]
    fn secrets_are_stored_only_for_credentials_that_keep_them_in_the_store() {
        let mut d = Demo::new();
        d.define("team", "{scopes: ['GET https://api.example.org/**']}", false).unwrap();
        assert_eq!(row(&d, "team").state, "missing");
        d.set("team", "abc123\n").unwrap();
        assert_eq!(row(&d, "team").state, "ready");
        assert!(d.test("team").ok && d.test("team").headers == ["Authorization"]);
        assert_eq!(d.clear("team").unwrap(), Vec::<String>::new());
        assert_eq!(d.clear("team").unwrap(), ["team had no stored secret"]);
        for (name, secret, error) in [
            ("registry", "x", "gets its secret from env REGISTRY_TOKEN"),
            ("team", "", "the secret is empty"),
            ("team", "two words", "printable ASCII on one line, without spaces"),
            ("nope", "x", "no credential is named `nope`"),
        ] {
            assert!(d.set(name, secret).unwrap_err().contains(error), "{name}");
        }
        assert_eq!(d.text.matches("abc123").count(), 0, "a secret never reaches the file");
    }

    #[test]
    fn a_credential_is_defined_changed_and_removed_like_on_the_host() {
        let mut d = Demo::new();
        let notes = d.define("wide", "{env: WIDE_TOKEN, scopes: ['https://api.example.org/**']}", false).unwrap();
        assert!(notes.iter().any(|n| n.contains("is broad")), "{notes:?}");
        assert!(d.define("wide", "{}", false).unwrap_err().contains("already defined"));
        assert!(d.define("Bad Name", "{}", false).is_err());
        assert!(d.define("odd", "{nope: 1}", false).is_err());
        assert!(d.define("odd", "{}", false).unwrap_err().contains("scopes"), "a stored secret needs somewhere to go");
        d.define("wide", "{env: WIDE_TOKEN, scopes: ['GET https://api.example.org/**']}", true).unwrap();
        assert_eq!(row(&d, "wide").scopes, ["GET https://api.example.org/**"]);
        assert!(d.text.starts_with("# yaml-language-server: $schema="), "the schema line stays");
        // A definition of the built-in name covers it; removing that definition brings the built-in back.
        d.define("github", "{provider: gh, with: {hostname: ghe.example.org}, scopes: ['https://ghe.example.org/**']}", false).unwrap();
        assert_eq!(row(&d, "github").origin, "file");
        d.remove("github", true).unwrap();
        assert_eq!(row(&d, "github").origin, "builtin");
        assert!(d.remove("github", true).unwrap_err().contains("built in"));
        assert!(d.remove("ghost", false).unwrap_err().contains("no credential is named"));
        d.remove("model-api", false).unwrap();
        assert!(d.list(&none(), false, Vec::new()).unwrap().credentials.iter().all(|c| c.name != "model-api") && !d.stored.contains("model-api"));
    }

    #[test]
    fn a_file_with_errors_is_refused_and_one_with_warnings_is_kept() {
        let mut d = Demo::new();
        let before = d.text.clone();
        for text in ["credentials: [", "version: 1\nkind: Credentials\ncredentials:\n  x:\n    nope: 1\n", "version: 1\nkind: Credentials\ncredentials:\n  x:\n    env: A\n    provider: gh\n    scopes: [GET https://a.org/**]\n"] {
            assert!(d.write(text.into()).is_err(), "{text}");
            assert_eq!(d.text, before);
        }
        let notes = d.write("version: 1\nkind: Credentials\ncredentials:\n  x:\n    env: A\n    scopes: ['https://a.org/**']\n".into()).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(d.list(&none(), false, Vec::new()).unwrap().credentials.len(), 2, "github and x");
    }

    #[test]
    fn tests_say_what_is_missing_or_what_would_be_sent() {
        let d = Demo::new();
        let github = d.test("github");
        assert!(github.ok && github.expires_in == Some(300) && github.headers == ["Authorization"], "{github:?}");
        assert!(github.message.starts_with("a secret was found and would be sent as bearer"));
        assert!(!d.test("registry").ok && d.test("registry").message.contains("has no secret"));
        assert!(!d.test("azure").ok);
        assert!(d.test("nope").message.contains("no credential is named"));
    }

    #[test]
    fn names_are_offered_for_the_profile_being_edited() {
        let d = Demo::new();
        let used = BTreeMap::from([
            ("model-api".to_owned(), vec!["profile dev".to_owned(), "profile ci".to_owned()]),
            ("mine".to_owned(), vec!["profile x".to_owned()]),
        ]);
        let list = d.suggest(&used, &["registry".into(), "BAD NAME".into()]).unwrap();
        let names: Vec<_> = list.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["registry", "model-api", "mine", "azure", "github"], "here first, then the most used, then the rest by name");
        assert_eq!(list[2].origin, None, "nothing defines it yet");
        assert_eq!(list[4].origin.as_deref(), Some("builtin"));
        assert!(list[0].here && !list[1].here);
    }
}

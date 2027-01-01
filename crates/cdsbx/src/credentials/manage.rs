//! Changing what the host offers: the text of `credentials.yaml`, one credential in it, and the secrets behind the names.
//! The commands and the desktop app go through here, so both check what they write the same way.
use super::{registry, Book, Origin};
use anyhow::{bail, ensure, Context, Result};
use cdsbx_spec::{
    credential::{self, Grant},
    Report, Severity,
};
use serde::Serialize;
use std::path::Path;

/// What a change that went through still has to say: the warnings and notes of its report, one line each.
pub fn notes(report: &Report) -> Vec<String> {
    report
        .items
        .iter()
        .filter(|d| d.severity != Severity::Error)
        .map(|d| d.text())
        .collect()
}

/// What [`Book::remove`] took away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Removed {
    /// The credential was defined in `credentials.yaml`.
    pub definition: bool,
    /// A secret was stored for it, and is gone.
    pub secret: bool,
}

impl Book {
    fn folder(&self) -> Result<&Path> {
        self.root().context("this host keeps no credentials.yaml")
    }

    /// The text of `credentials.yaml`, or what a new one starts as.
    pub fn text(&self) -> Result<String> {
        registry::read_text(self.folder()?)
    }

    /// Check the text of a `credentials.yaml`.
    pub fn check_text(text: &str) -> Report {
        registry::check_text(text)
    }

    /// Replace `credentials.yaml`. The text must have no errors. The file it replaces is kept as
    /// `credentials.yaml.bak`.
    pub fn save_text(&self, text: &str) -> Result<Report> {
        let report = registry::write_text(self.folder()?, text)?;
        self.reload();
        Ok(report)
    }

    /// Add a credential, or replace the one of that name. The file is written again as plain YAML, without comments.
    pub fn define(&self, name: &str, grant: Grant, replace: bool) -> Result<Report> {
        credential::check_name(name).map_err(anyhow::Error::msg)?;
        let folder = self.folder()?;
        let report = registry::edit(folder, |grants| {
            ensure!(
                replace || !grants.credentials.contains_key(name),
                "credential `{name}` is already defined; `--replace` changes it"
            );
            ensure!(
                grants.credentials.len() < credential::MAX_CREDENTIALS || grants.credentials.contains_key(name),
                "at most {} credentials",
                credential::MAX_CREDENTIALS
            );
            grants.credentials.insert(name.to_owned(), grant);
            Ok(())
        })?;
        self.reload();
        Ok(report)
    }

    /// [`Self::define`] for the YAML that follows the name in `credentials.yaml`, such as `{env: GITHUB_TOKEN}`. Nothing
    /// at all is a credential that keeps its secret in the credential store.
    pub fn define_yaml(&self, name: &str, yaml: &str, replace: bool) -> Result<Report> {
        ensure!(yaml.len() <= 16 * 1024, "a credential is at most 16 KiB of YAML");
        let grant = if yaml.trim().is_empty() {
            Grant::default()
        } else {
            serde_yaml::from_str(yaml).context("the credential is not valid YAML for a credential")?
        };
        self.define(name, grant, replace)
    }

    /// The text of a provider's file, whether it can be used or not. A built-in provider that has no file of its own
    /// gives the YAML it is defined by: saving that is how a built-in provider is replaced.
    pub fn provider_text(&self, name: &str) -> Result<String> {
        registry::provider_text(self.folder()?, name)
    }

    /// Whether `providers/NAME.yaml` exists, usable or not.
    pub fn has_provider_file(&self, name: &str) -> bool {
        self.folder().is_ok_and(|root| registry::has_provider_file(root, name))
    }

    /// Check the text of the file `providers/NAME.yaml`: what a provider file asks for, and that it says `name: NAME`.
    pub fn check_provider_text(name: &str, text: &str) -> Report {
        registry::check_provider_text(name, text)
    }

    /// The `name:` that the text of a provider gives itself, which is also the name of its file.
    pub fn provider_named(text: &str) -> Result<String> {
        registry::provider_named(text)
    }

    /// Write `providers/NAME.yaml`. The text must have no errors and say `name: NAME`. With `create`, a provider
    /// that has a file already is refused. The file it replaces is kept as `NAME.yaml.bak`.
    pub fn save_provider(&self, name: &str, text: &str, create: bool) -> Result<Report> {
        let report = registry::write_provider(self.folder()?, name, text, create)?;
        self.reload();
        Ok(report)
    }

    /// Take the file of a provider away, keeping it as `NAME.yaml.bak`. A built-in provider that a file replaced is there
    /// again. Returns the credentials that name the provider and are left without one.
    pub fn remove_provider(&self, name: &str) -> Result<Vec<String>> {
        registry::remove_provider(self.folder()?, name)?;
        self.reload();
        let registry = self.registry();
        Ok(registry
            .credentials
            .iter()
            .filter(|(_, entry)| entry.grant.provider.as_deref() == Some(name) && !registry.providers.contains_key(name))
            .map(|(credential, _)| credential.clone())
            .collect())
    }

    /// Remove the definition of a credential from `credentials.yaml` and, unless `keep_secret`, its stored secret. A
    /// built-in credential has no definition to remove: only a definition of the same name in the file goes away, and
    /// the built-in one is there again.
    pub fn remove(&self, name: &str, keep_secret: bool) -> Result<Removed> {
        credential::check_name(name).map_err(anyhow::Error::msg)?;
        let folder = self.folder()?;
        let defined = self
            .registry()
            .credentials
            .get(name)
            .is_some_and(|entry| entry.origin == Origin::File);
        let mut removed = Removed::default();
        if defined {
            registry::edit(folder, |grants| {
                removed.definition = grants.credentials.remove(name).is_some();
                Ok(())
            })?;
        }
        if !keep_secret {
            removed.secret = self.clear_secret(name)?;
        }
        self.reload();
        if !removed.definition && !removed.secret {
            if self.registry().credentials.contains_key(name) {
                bail!("credential `{name}` is built in; there is nothing of it in credentials.yaml to remove");
            }
            bail!("no credential is named `{name}`");
        }
        Ok(removed)
    }
}

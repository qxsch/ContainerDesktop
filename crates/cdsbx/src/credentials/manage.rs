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

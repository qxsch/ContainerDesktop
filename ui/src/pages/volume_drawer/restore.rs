//! The Restore dialog, which also imports files: what a restore needs from the user is decided by pure helpers.

use super::common::*;
use super::dialogs::volume_names;
use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretNeed {
    No,
    /// An imported file may be encrypted without saying so in its name.
    Optional,
    Required,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RestoreNeeds {
    /// The user has to confirm, naming the target, before anything is overwritten.
    pub confirm_overwrite: bool,
    /// Running containers write to the target: they have to be stopped for the restore.
    pub stop_users: bool,
    pub secret: SecretNeed,
}

/// What the dialog has to ask for, given the source, the mode and the containers writing to the target.
pub fn restore_needs(intent: &RestoreIntent, mode: RestoreMode, writers: usize) -> RestoreNeeds {
    let secret = if intent.encrypted {
        SecretNeed::Required
    } else {
        match &intent.source {
            RestoreSource::File { path } if is_age_file(path) => SecretNeed::Required,
            RestoreSource::File { .. } | RestoreSource::Registry { .. } => SecretNeed::Optional,
            _ => SecretNeed::No,
        }
    };
    RestoreNeeds { confirm_overwrite: mode.overwrites(), stop_users: mode.overwrites() && writers > 0, secret }
}

/// The volume a restore goes into: a free name for a new one, an existing one for Replace and Merge.
pub fn restore_target(mode: RestoreMode, new_name: &str, existing: &str, volumes: &[String]) -> Result<String, String> {
    match mode {
        RestoreMode::New => check_new_volume_name(new_name, volumes),
        RestoreMode::Replace | RestoreMode::Merge => {
            let existing = existing.trim();
            if volumes.iter().any(|v| v == existing) {
                Ok(existing.to_string())
            } else {
                Err("Choose the volume to restore into.".to_string())
            }
        }
    }
}

/// A passphrase is used as typed; a pasted age secret key loses the white space around it.
pub fn normalize_secret(text: &str) -> Option<Secret> {
    if text.is_empty() {
        None
    } else if text.trim().starts_with("AGE-SECRET-KEY-") {
        Some(Secret::new(text.trim()))
    } else {
        Some(Secret::new(text))
    }
}

pub fn build_restore(intent: &RestoreIntent, mode: RestoreMode, target: String, stop_users: bool, confirmed: bool, secret: &str, writers: usize) -> Result<RestoreRequest, String> {
    let needs = restore_needs(intent, mode, writers);
    let secret = normalize_secret(secret);
    if needs.secret == SecretNeed::Required && secret.is_none() {
        return Err("This archive is encrypted. Enter its passphrase, or the age secret key that matches its public key.".to_string());
    }
    if needs.stop_users && !stop_users {
        return Err(format!("{} still write to {target}. Allow stopping them for the restore, or stop them first.", fmt_count(writers, "container")));
    }
    Ok(RestoreRequest { source: intent.source.clone(), target, mode, stop_users: needs.stop_users && stop_users, confirm_overwrite: confirmed && needs.confirm_overwrite, secret })
}

fn fmt_count(n: usize, noun: &str) -> String {
    crate::fmt::count(n as u64, noun)
}

/// The name proposed for a new volume: the original name when it is free, else a numbered variant of it.
pub fn default_new_name(original: &str, volumes: &[String]) -> String {
    let original = original.trim();
    let original = if original.is_empty() { "imported" } else { original };
    if !volumes.iter().any(|v| v == original) {
        return original.to_string();
    }
    let base = format!("{original}-restored");
    let mut name = base.clone();
    let mut n = 2;
    while volumes.iter().any(|v| *v == name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// A volume name for a file that is imported: `shop_pgdata.tar.gz.age` becomes `shop_pgdata`.
pub fn volume_name_from_file(path: &str) -> String {
    let mut name = file_name(path);
    for suffix in [".age", ".gz", ".tgz", ".tar"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            name = stripped.to_string();
        }
    }
    let name: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '-' }).collect();
    name.trim_start_matches(['-', '_', '.']).to_string()
}

pub fn overwrite_text(mode: RestoreMode, target: &str) -> String {
    let what = match mode {
        RestoreMode::Replace => format!("Everything in {target} is deleted, then the restored files are written."),
        RestoreMode::Merge => format!("The restored files are written into {target}. Files of the same name are overwritten."),
        RestoreMode::New => String::new(),
    };
    format!("{what} A save point of the current state of {target} is always taken first, and it is used to roll back automatically if the restore fails.").trim().to_string()
}

/// Picks a file and opens the Import dialog for it.
pub fn start_import(store: Store) {
    let scope = store.engine_scope();
    leptos::task::spawn_local(async move {
        let filters = [("Volume archives", "*.tar;*.tar.gz;*.tgz;*.age"), ("All files", "*.*")];
        match api::pick_path(false, "Choose a volume archive to import", None, &filters).await {
            Ok(Some(path)) if store.engine_scope() == scope && store.volume_dialog.with_untracked(Option::is_none) => {
                let encrypted = is_age_file(&path);
                store.volume_dialog.set(Some(VolumeDialog::Restore(RestoreIntent {
                    label: file_name(&path),
                    volume: volume_name_from_file(&path),
                    source: RestoreSource::File { path },
                    encrypted,
                    import: true,
                    only_new: false,
                })));
            }
            Ok(_) => {}
            Err(e) => store.toast(ToastKind::Bad, e),
        }
    });
}

#[component]
pub fn RestoreDialog(intent: RestoreIntent) -> impl IntoView {
    let store = expect_context::<Store>();
    let volumes = volume_names(store);
    let exists = volumes.iter().any(|v| *v == intent.volume);
    let mode = RwSignal::new(RestoreMode::New);
    let new_name = RwSignal::new(default_new_name(&intent.volume, &volumes));
    let existing = RwSignal::new(if exists { intent.volume.clone() } else { volumes.first().cloned().unwrap_or_default() });
    let stop_users = RwSignal::new(false);
    let secret = RwSignal::new(String::new());
    let confirming = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    on_cleanup(move || {
        secret.try_set(String::new());
    });

    // The containers of the volume a restore would overwrite.
    let users: RwSignal<Option<(String, Result<Vec<VolumeUser>, String>)>> = RwSignal::new(None);
    Effect::new(move |_| {
        let name = existing.get();
        users.set(None);
        stop_users.set(false);
        if mode.get().overwrites() && !name.is_empty() {
            leptos::task::spawn_local(async move {
                let result = api::volume_users(&name).await;
                if existing.try_get_untracked().as_ref() == Some(&name) {
                    users.try_set(Some((name, result)));
                }
            });
        }
    });
    let writer_names = Memo::new(move |_| {
        if !mode.get().overwrites() {
            return Vec::new();
        }
        let name = existing.get();
        users.with(|u| match u {
            Some((for_volume, Ok(list))) if *for_volume == name => writers(list).iter().map(|u| u.name.clone()).collect(),
            _ => Vec::new(),
        })
    });

    let secret_need = restore_needs(&intent, RestoreMode::New, 0).secret;
    let import = intent.import;
    let only_new = intent.only_new;
    let title = if only_new { "New volume from save point" } else if import { "Import volume" } else { "Restore volume" };
    let source_icon = match intent.source {
        RestoreSource::SavePoint { .. } => "history",
        RestoreSource::Backup { .. } | RestoreSource::Registry { .. } => "database",
        RestoreSource::File { .. } => "file",
    };
    let label = intent.label.clone();

    let target_now = {
        let volumes = volumes.clone();
        move || restore_target(mode.get_untracked(), &new_name.get_untracked(), &existing.get_untracked(), &volumes)
    };
    let target_label = {
        let target_now = target_now.clone();
        move || target_now().unwrap_or_default()
    };
    let intent_for_submit = intent.clone();
    let submit = Callback::new(move |_: ()| {
        let m = mode.get_untracked();
        if m.overwrites() {
            match users.get_untracked() {
                Some((name, Ok(list))) if name == existing.get_untracked() => {
                    if let Some(user) = writers(&list).iter().find(|u| u.state == "paused") {
                        return error.set(Some(format!("{} is paused. Stop it manually before restoring.", user.name)));
                    }
                }
                Some((_, Err(e))) => return error.set(Some(format!("Cannot check volume users: {e}"))),
                _ => return error.set(Some("Wait for the writer check to finish.".into())),
            }
        }
        let request = target_now().and_then(|target| {
            build_restore(&intent_for_submit, m, target, stop_users.get_untracked(), confirming.get_untracked(), &secret.get_untracked(), writer_names.with_untracked(Vec::len))
        });
        match request {
            Ok(request) if request.mode.overwrites() && !request.confirm_overwrite => {
                error.set(None);
                confirming.set(true);
            }
            Ok(request) => submit_job(store, busy, error, async move { api::volume_restore(&request).await }),
            Err(e) => error.set(Some(e)),
        }
    });

    let mode_button = {
        let none_to_overwrite = volumes.is_empty();
        move |m: RestoreMode, text: &'static str| {
            view! {
                <button class=move || if mode.get() == m { "on" } else { "" } disabled=m.overwrites() && none_to_overwrite on:click=move |_| { mode.set(m); error.set(None); }>{text}</button>
            }
        }
    };

    let form = move || {
        let options_source = volumes.clone();
        let label = label.clone();
        view! {
            <div class="vd-source"><Icon name=source_icon size=16/><div><span class="faint">{if import { "Importing" } else { "Restoring" }}</span><strong>{label}</strong></div></div>
            <div class="field">
                <label class="field-label">{if only_new { "Name of the new volume" } else { "Restore into" }}</label>
                {(!only_new).then(|| view! {
                    <div class="seg">
                        {mode_button(RestoreMode::New, "New volume")}
                        {mode_button(RestoreMode::Replace, "Replace a volume")}
                        {mode_button(RestoreMode::Merge, "Merge into a volume")}
                    </div>
                })}
                {move || match mode.get() {
                    RestoreMode::New => view! {
                        <input class="input" style="margin-top:10px" placeholder="Name of the new volume" spellcheck="false" prop:value=move || new_name.get() on:input=move |ev| new_name.set(event_target_value(&ev))/>
                        <p class="field-hint">"The volume is created from the data. Nothing that exists is changed."</p>
                    }.into_any(),
                    m => view! {
                        <select class="input" style="margin-top:10px" prop:value=move || existing.get() on:change=move |ev| existing.set(event_target_value(&ev))>
                            {options_source.iter().map(|v| view! { <option value=v.clone()>{v.clone()}</option> }).collect_view()}
                        </select>
                        <p class="field-hint">{if m == RestoreMode::Replace {
                            "Everything in the volume is deleted first, then the data is restored. You are asked to confirm."
                        } else {
                            "The files in the volume stay; the restored files are written on top, and files of the same name are overwritten. You are asked to confirm."
                        }}</p>
                    }.into_any(),
                }}
            </div>
            {move || {
                let names = writer_names.get();
                (!names.is_empty()).then(|| view! {
                    <div class="check-row">
                        <label class="check">
                            <input type="checkbox" prop:checked=move || stop_users.get() on:change=move |ev| stop_users.set(event_target_checked(&ev))/>
                            <span>
                                <strong>"Stop these containers for the restore and start them again"</strong>
                                <br/>
                                <span class="faint">{names.join(", ")}</span>
                            </span>
                        </label>
                    </div>
                })
            }}
            {(secret_need != SecretNeed::No).then(|| view! {
                <div class="field">
                    <label class="field-label">{if secret_need == SecretNeed::Required { "Passphrase or secret key" } else { "Passphrase or secret key (only if the archive is encrypted)" }}</label>
                    <input class="input" type="password" autocomplete="off" spellcheck="false" prop:value=move || secret.get() on:input=move |ev| secret.set(event_target_value(&ev))/>
                    <p class="field-hint">"The passphrase the archive was encrypted with, or the age secret key (AGE-SECRET-KEY-1…) that matches its public key. It is used once and never stored."</p>
                </div>
            })}
        }
    };
    let confirm = {
        let target_label = target_label.clone();
        move || {
            let target = target_label();
            let m = mode.get_untracked();
            let heading = if m == RestoreMode::Replace { format!("Replace the volume {target}?") } else { format!("Merge into the volume {target}?") };
            view! {
                {note("bad", "alert", view! { <strong>{heading}</strong> })}
                <p class="vd-confirm-text">{overwrite_text(m, &target)}</p>
            }
        }
    };
    let go_label = {
        move || {
            if confirming.get() {
                match mode.get() {
                    RestoreMode::Replace => "Replace the volume",
                    _ => "Merge into the volume",
                }
            } else if mode.get().overwrites() {
                "Continue…"
            } else if import {
                "Import"
            } else {
                "Restore"
            }
        }
    };

    view! {
        <DialogFrame title=title.to_string()>
            <div class="modal-body pad">
                {move || if confirming.get() { confirm().into_any() } else { form().into_any() }}
                <FormError error=error/>
            </div>
            <div class="modal-actions pad">
                {move || if confirming.get() {
                    view! { <button class="btn" on:click=move |_| confirming.set(false)>"Back"</button> }.into_any()
                } else {
                    view! { <button class="btn" on:click=move |_| close_dialog(store)>"Cancel"</button> }.into_any()
                }}
                <button class=move || if confirming.get() { "btn danger" } else { "btn primary" } disabled=move || busy.get() on:click=move |_| submit.run(())>
                    {move || if busy.get() { "Starting…" } else { go_label() }}
                </button>
            </div>
        </DialogFrame>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(source: RestoreSource, encrypted: bool) -> RestoreIntent {
        RestoreIntent { source, label: "x".to_string(), volume: "data".to_string(), encrypted, import: false, only_new: false }
    }

    fn save_point() -> RestoreIntent {
        intent(RestoreSource::SavePoint { id: "sp1".to_string() }, false)
    }

    fn file(path: &str) -> RestoreIntent {
        intent(RestoreSource::File { path: path.to_string() }, false)
    }

    #[test]
    fn a_new_volume_needs_nothing_and_an_overwrite_needs_a_confirmation() {
        let needs = restore_needs(&save_point(), RestoreMode::New, 0);
        assert_eq!(needs, RestoreNeeds { confirm_overwrite: false, stop_users: false, secret: SecretNeed::No });
        let needs = restore_needs(&save_point(), RestoreMode::Replace, 0);
        assert!(needs.confirm_overwrite && !needs.stop_users);
        assert!(restore_needs(&save_point(), RestoreMode::Merge, 0).confirm_overwrite);
    }

    #[test]
    fn running_writers_have_to_be_stopped_to_overwrite() {
        assert!(restore_needs(&save_point(), RestoreMode::Replace, 2).stop_users);
        assert!(!restore_needs(&save_point(), RestoreMode::New, 2).stop_users);
    }

    #[test]
    fn encrypted_sources_need_a_secret_and_unknown_files_may_have_one() {
        assert_eq!(restore_needs(&intent(RestoreSource::Backup { id: "b".to_string() }, true), RestoreMode::New, 0).secret, SecretNeed::Required);
        assert_eq!(restore_needs(&file("C:\\x\\data.tar.gz.age"), RestoreMode::New, 0).secret, SecretNeed::Required);
        assert_eq!(restore_needs(&file("C:\\x\\data.tar"), RestoreMode::New, 0).secret, SecretNeed::Optional);
    }

    #[test]
    fn the_request_carries_the_confirmation_and_the_secret_only_when_needed() {
        let encrypted = intent(RestoreSource::Backup { id: "b".to_string() }, true);
        assert!(build_restore(&encrypted, RestoreMode::New, "data2".to_string(), false, false, "", 0).is_err());
        let request = build_restore(&encrypted, RestoreMode::New, "data2".to_string(), false, false, "correct horse", 0).unwrap();
        assert!(!request.confirm_overwrite && !request.stop_users);
        assert_eq!(request.secret.as_ref().map(Secret::expose), Some("correct horse"));

        let replace = build_restore(&save_point(), RestoreMode::Replace, "data".to_string(), false, false, "", 0).unwrap();
        assert!(!replace.confirm_overwrite);
        let confirmed = build_restore(&save_point(), RestoreMode::Replace, "data".to_string(), false, true, "", 0).unwrap();
        assert!(confirmed.confirm_overwrite);
        let new = build_restore(&save_point(), RestoreMode::New, "fresh".to_string(), true, true, "", 0).unwrap();
        assert!(!new.confirm_overwrite && !new.stop_users);
    }

    #[test]
    fn writers_must_be_allowed_to_stop() {
        let err = build_restore(&save_point(), RestoreMode::Merge, "data".to_string(), false, true, "", 2).unwrap_err();
        assert!(err.starts_with("2 containers still write to data"));
        let request = build_restore(&save_point(), RestoreMode::Merge, "data".to_string(), true, true, "", 2).unwrap();
        assert!(request.stop_users && request.confirm_overwrite);
    }

    #[test]
    fn the_target_is_a_free_name_or_an_existing_volume() {
        let volumes = vec!["data".to_string(), "logs".to_string()];
        assert_eq!(restore_target(RestoreMode::New, "fresh", "", &volumes), Ok("fresh".to_string()));
        assert!(restore_target(RestoreMode::New, "data", "", &volumes).is_err());
        assert_eq!(restore_target(RestoreMode::Replace, "", "logs", &volumes), Ok("logs".to_string()));
        assert!(restore_target(RestoreMode::Merge, "", "nope", &volumes).is_err());
    }

    #[test]
    fn secrets_are_taken_as_typed_except_for_pasted_keys() {
        assert_eq!(normalize_secret(""), None);
        assert_eq!(normalize_secret(" pass phrase ").unwrap().expose(), " pass phrase ");
        assert_eq!(normalize_secret("  AGE-SECRET-KEY-1ABC\n").unwrap().expose(), "AGE-SECRET-KEY-1ABC");
    }

    #[test]
    fn proposed_names_avoid_existing_volumes() {
        let volumes = vec!["data".to_string(), "data-restored".to_string()];
        assert_eq!(default_new_name("gone", &volumes), "gone");
        assert_eq!(default_new_name("data", &volumes), "data-restored-2");
        assert_eq!(default_new_name("", &volumes), "imported");
    }

    #[test]
    fn imported_files_suggest_a_volume_name() {
        assert_eq!(volume_name_from_file("C:\\Users\\me\\Downloads\\shop_pgdata.tar.gz"), "shop_pgdata");
        assert_eq!(volume_name_from_file("/home/me/data 1.tar.gz.age"), "data-1");
        assert_eq!(volume_name_from_file("C:\\x\\.tar"), "");
    }

    #[test]
    fn the_overwrite_warning_names_the_target_and_the_safety_net() {
        let text = overwrite_text(RestoreMode::Replace, "data");
        assert!(text.contains("Everything in data is deleted"));
        assert!(text.contains("save point") && text.contains("roll back automatically"));
        assert!(overwrite_text(RestoreMode::Merge, "data").contains("overwritten"));
    }
}

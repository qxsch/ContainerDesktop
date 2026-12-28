//! The Debug tab of a container: a shell for containers that have none (distroless, scratch).
//!
//! The helper supplies the tools without rebuilding the image. It can modify the running workload and its mounts.

use crate::api;
use crate::components::*;
use crate::data;
use crate::pages::terminal::{TerminalTarget, TerminalView};
use cd_models::*;
use leptos::prelude::*;
use serde::Serialize;

#[derive(Serialize)]
struct CheckArgs<'a> {
    id: &'a str,
    image: Option<&'a str>,
}

#[derive(Serialize)]
struct StartArgs<'a> {
    id: &'a str,
    image: Option<&'a str>,
    request_id: u32,
    cols: u32,
    rows: u32,
}

fn image_arg(image: &str) -> Option<&str> {
    let image = image.trim();
    (!image.is_empty()).then_some(image)
}

/// What a debug shell on the container would do, and whether it can open. Creates nothing.
pub async fn check(id: &str, image: &str) -> Result<DebugShellCheck, String> {
    api::call("debug_shell_check", &CheckArgs { id, image: image_arg(image) }).await
}

/// Opens a debug shell and returns its terminal session, which `exec_write`, `exec_resize` and `exec_stop` serve.
pub async fn start(id: &str, image: &str, cols: u32, rows: u32, pull: data::PullSignal) -> Result<String, String> {
    let request_id = data::begin_pull(pull);
    let result = api::call("debug_shell_start", &StartArgs { id, image: image_arg(image), request_id, cols, rows }).await;
    data::finish_pull(request_id);
    result
}

/// Whether a failed terminal start means the container has no shell.
pub fn is_missing_shell(error: &str) -> bool {
    error.contains("executable file not found")
}

/// Docker can accept the exec request but report a missing executable in the terminal stream.
pub fn session_lacks_shell(exit_code: Option<i64>, output: &str) -> bool {
    matches!(exit_code, Some(126 | 127)) && is_missing_shell(output)
}

#[component]
pub fn DebugTab(id: String, #[prop(into)] running: Signal<bool>) -> impl IntoView {
    let image = RwSignal::new(DEFAULT_DEBUG_IMAGE.to_string());
    let verdict: RwSignal<Option<Result<DebugShellCheck, String>>> = RwSignal::new(None);
    // The helper image of the open session; the shell is open while this is set.
    let open: RwSignal<Option<String>> = RwSignal::new(None);

    let recheck = {
        let id = id.clone();
        move || {
            let id = id.clone();
            let wanted = image.get_untracked();
            verdict.set(None);
            leptos::task::spawn_local(async move {
                let result = check(&id, &wanted).await;
                // A newer image was typed meanwhile.
                if image.try_get_untracked().as_ref() == Some(&wanted) {
                    verdict.set(Some(result));
                }
            });
        }
    };
    {
        let recheck = recheck.clone();
        Effect::new(move |_| {
            running.track();
            recheck();
        });
    }

    let intro = {
        let recheck = recheck.clone();
        move || {
            let can_open = move || running.get() && verdict.with(|v| matches!(v, Some(Ok(c)) if c.ok));
            let verdict_view = move || match verdict.get() {
                None => view! { <div class="debug-checking faint">"Checking what a debug shell would do…"</div> }.into_any(),
                Some(Err(e)) => view! { <div class="form-error">{e}</div> }.into_any(),
                Some(Ok(c)) => view! {
                    {c.blockers.iter().map(|b| view! { <div class="form-error">{b.clone()}</div> }).collect_view()}
                    <ul class="debug-notes">{c.notes.iter().map(|n| view! { <li>{n.clone()}</li> }).collect_view()}</ul>
                }
                .into_any(),
            };
            let present = move || verdict.with(|v| match v {
                Some(Ok(c)) if c.image_present => Some(view! { <span class="badge ok">"On this machine"</span> }.into_any()),
                Some(Ok(_)) => Some(view! { <span class="badge info">"Not here yet · pulled first"</span> }.into_any()),
                _ => None,
            });
            let recheck = recheck.clone();
            view! {
                <div class="debug-intro">
                    <div class="debug-hero">
                        <Icon name="terminal" size=22/>
                        <div>
                            <h3>"Debug a container that has no shell"</h3>
                            <p class="muted">"For images without a shell, start a temporary helper alongside this container. It can access the container's processes and files under /proc/1/root. Use a trusted image: changes made from the shell can affect the running workload and mounted data."</p>
                        </div>
                    </div>
                    {move || (!running.get()).then(|| view! { <div class="form-error">"The container is not running. Start it to open a debug shell."</div> })}
                    {verdict_view}
                    <div class="field">
                        <label class="field-label field-label-row"><span>"Helper image"</span>{present}</label>
                        <input class="input mono" prop:value=move || image.get() placeholder=DEFAULT_DEBUG_IMAGE
                            on:input=move |ev| { verdict.set(None); image.set(event_target_value(&ev)); }
                            on:change=move |_| recheck()/>
                        <p class="gpu-note">"Needs sh and sleep. busybox is small; alpine or a toolbox image give more tools."</p>
                    </div>
                    <div class="debug-actions">
                        <button class="btn primary" disabled=move || !can_open() on:click=move |_| {
                            if let Some(Ok(check)) = verdict.get_untracked() {
                                open.set(Some(check.image));
                            }
                        }>
                            <Icon name="terminal" size=15/>"Open debug shell"
                        </button>
                    </div>
                </div>
            }
        }
    };

    let session = {
        let id = id.clone();
        move |helper: String| {
            let pull: data::PullSignal = RwSignal::new((0, None));
            let pulling = move || pull.get().1.filter(|p| !p.done).map(|p| view! {
                <div class="debug-pull">{super::create_dialogs::pull_progress(p)}</div>
            });
            view! {
                <div class="log-toolbar debug-strip">
                    <span class="badge accent">"Debug shell"</span>
                    <span class="faint" style="font-size:12px">{format!("helper {helper} · removed when closed")}</span>
                    <span style="flex:1"></span>
                    <button class="btn sm" on:click=move |_| open.set(None)><Icon name="x" size=14/>"Close debug shell"</button>
                </div>
                {pulling}
                <TerminalView target=TerminalTarget::Debug { id: id.clone(), image: helper, pull } running=running/>
            }
        }
    };

    move || match open.get() {
        Some(helper) => session(helper).into_any(),
        None => intro().into_any(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_shell_is_recognised_in_the_engines_words() {
        assert!(is_missing_shell(r#"OCI runtime exec failed: exec failed: unable to start container process: exec: "sh": executable file not found in $PATH: unknown"#));
        assert!(!is_missing_shell("container is paused"));
    }

    #[test]
    fn a_session_that_ended_for_want_of_a_shell_is_recognised() {
        let real = "OCI runtime exec failed: exec failed: unable to start container process: exec: \"sh\": executable file not found in $PATH\r\n";
        assert!(session_lacks_shell(Some(127), real));
        assert!(!session_lacks_shell(Some(0), real));
        assert!(!session_lacks_shell(Some(127), "bash: foo: command not found"));
        assert!(!session_lacks_shell(None, real));
    }

    #[test]
    fn an_empty_image_means_the_default() {
        assert_eq!(image_arg("  "), None);
        assert_eq!(image_arg(" alpine:3 "), Some("alpine:3"));
    }
}

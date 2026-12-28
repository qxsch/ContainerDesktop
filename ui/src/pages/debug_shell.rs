//! The debug shell of a container: a shell for containers that have none (distroless, scratch).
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

/// What opening the debug shell does, for the tooltip of its badge.
pub(super) const HELPER_NOTE: &str = "Use a trusted image. The helper runs as root with SYS_PTRACE and can change the workload and its mounts, including shared folders. Closing the shell removes the helper, not those changes.";

/// The Terminal tab of a container: its own shell, or the debug shell when it has none. The shell button of the
/// toolbar switches between the two, and a container whose shell cannot start leads on to the debug shell by itself.
#[component]
pub fn ContainerTerminal(id: String, #[prop(into)] running: Signal<bool>) -> impl IntoView {
    // None is the container's own shell. Some(true) is the debug shell reached because no shell could start.
    let debug: RwSignal<Option<bool>> = RwSignal::new(None);
    let to_debug = Callback::new(move |no_shell: bool| debug.set(Some(no_shell)));
    let to_normal = Callback::new(move |_: bool| debug.set(None));
    move || match debug.get() {
        None => view! { <TerminalView target=TerminalTarget::Container(id.clone()) running=running on_debug=to_debug/> }.into_any(),
        Some(no_shell) => view! { <DebugShell id=id.clone() running=running no_shell=no_shell on_normal=to_normal/> }.into_any(),
    }
}

#[component]
fn DebugShell(id: String, #[prop(into)] running: Signal<bool>, no_shell: bool, on_normal: Callback<bool>) -> impl IntoView {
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
                None => view! { <div class="gpu-note">"Checking the container…"</div> }.into_any(),
                Some(Err(e)) => view! { <div class="form-error">{e}</div> }.into_any(),
                Some(Ok(c)) => view! {
                    {c.blockers.iter().map(|b| view! { <div class="form-error">{b.clone()}</div> }).collect_view()}
                    {c.notes.iter().map(|n| view! { <div class="gpu-note">{n.clone()}</div> }).collect_view()}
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
                <div class="log-toolbar">
                    {if no_shell { view! { <span class="badge warn" title=HELPER_NOTE>"No shell in this container"</span> }.into_any() } else { view! { <span class="badge info" title=HELPER_NOTE>"Debug shell"</span> }.into_any() }}
                    <span style="flex:1"></span>
                    <button class="btn sm" title="Back to the container's own shell" on:click=move |_| on_normal.run(false)><Icon name="terminal" size=14/>"Normal shell"</button>
                </div>
                <div class="debug-intro">
                    {move || (!running.get()).then(|| view! { <div class="form-error">"The container is not running. Start it to open a debug shell."</div> })}
                    {verdict_view}
                    <div class="field">
                        <label class="field-label field-label-row"><span>"Helper image"</span>{present}</label>
                        <div class="debug-row">
                            <input class="input mono" aria-label="Helper image" prop:value=move || image.get() placeholder=DEFAULT_DEBUG_IMAGE title="Choose a trusted image with sh and sleep."
                                on:input=move |ev| { verdict.set(None); image.set(event_target_value(&ev)); }
                                on:change=move |_| recheck()/>
                            <button class="btn primary" disabled=move || !can_open() on:click=move |_| {
                                if let Some(Ok(check)) = verdict.get_untracked() {
                                    open.set(Some(check.image));
                                }
                            }>
                                <Icon name="terminal" size=15/>"Open debug shell"
                            </button>
                        </div>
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
                {pulling}
                <TerminalView target=TerminalTarget::Debug { id: id.clone(), image: helper, pull } running=running on_debug=on_normal/>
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

//! The Schedule tab: save point and backup plans with retention, automatic save points before changes, and how
//! scheduled copies treat running containers.

use super::common::*;
use super::jobs::busy_volume;
use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

/// A whole number typed into a field.
pub fn parse_whole(text: &str, what: &str) -> Result<u32, String> {
    text.trim().parse::<u32>().map_err(|_| format!("{what} has to be a whole number."))
}

/// One line about when a plan runs next.
pub fn next_text(status: &PlanStatus, enabled: bool, now: i64) -> String {
    if status.running {
        "Running now".to_string()
    } else if !enabled {
        "Off".to_string()
    } else {
        match status.next_run {
            Some(ts) => format!("Next run {}", until_label(ts - now)),
            None => "Next run when Container Desktop is ready".to_string(),
        }
    }
}

#[derive(Clone, Copy)]
struct PlanForm {
    enabled: RwSignal<bool>,
    every: RwSignal<String>,
    custom: RwSignal<bool>,
    keep_last: RwSignal<String>,
    max_age: RwSignal<String>,
}

impl PlanForm {
    fn new(enabled: bool, every_hours: u32, retention: &Retention) -> Self {
        Self {
            enabled: RwSignal::new(enabled),
            every: RwSignal::new(every_hours.to_string()),
            custom: RwSignal::new(!EVERY_PRESETS.iter().any(|(h, _)| *h == every_hours)),
            keep_last: RwSignal::new(retention.keep_last.to_string()),
            max_age: RwSignal::new(retention.max_age_days.to_string()),
        }
    }

    fn every_hours(&self, what: &str) -> Result<u32, String> {
        parse_whole(&self.every.get_untracked(), &format!("The {what} interval"))
    }

    fn retention(&self, what: &str) -> Result<Retention, String> {
        Ok(Retention {
            keep_last: parse_whole(&self.keep_last.get_untracked(), &format!("The number of {what} to keep"))?,
            max_age_days: parse_whole(&self.max_age.get_untracked(), &format!("The maximum age of {what}"))?,
        })
    }
}

#[component]
pub fn ScheduleTab(volume: String) -> impl IntoView {
    let loaded: RwSignal<Option<Result<PolicyView, String>>> = RwSignal::new(None);
    let name = volume.clone();
    leptos::task::spawn_local(async move {
        loaded.try_set(Some(api::volume_policy_get(&name).await));
    });
    move || match loaded.get() {
        None => view! { <Spinner label="Loading the schedule…"/> }.into_any(),
        Some(Err(e)) => note("warn", "alert", format!("Cannot read the schedule: {e}")).into_any(),
        Some(Ok(initial)) => view! { <PolicyEditor volume=volume.clone() initial=initial/> }.into_any(),
    }
}

#[component]
fn PolicyEditor(volume: String, initial: PolicyView) -> impl IntoView {
    let store = expect_context::<Store>();
    let PolicyView { policy, savepoints: sp_status, backups: bk_status } = initial;

    let sp = PlanForm::new(policy.savepoints.enabled, policy.savepoints.every_hours, &policy.savepoints.retention);
    let bk = PlanForm::new(policy.backups.enabled, policy.backups.every_hours, &policy.backups.retention);
    let compression = RwSignal::new(policy.backups.compression);
    let encryption = EncryptionState::new();
    if !policy.backups.recipient.trim().is_empty() {
        encryption.kind.set(EncryptionKind::Recipient);
        encryption.recipient.set(policy.backups.recipient.clone());
    }
    on_cleanup(move || encryption.wipe());
    let target = TargetState::new(&policy.backups.target);
    let before_enabled = RwSignal::new(policy.before_change.enabled);
    let before_keep = RwSignal::new(policy.before_change.keep.to_string());
    let quiesce = QuiesceState::new(&policy.quiesce);

    let sp_status = RwSignal::new(sp_status);
    let bk_status = RwSignal::new(bk_status);
    let saving = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    // A finished job may have been a scheduled run: read the status again, but leave the form alone.
    let name = volume.clone();
    Effect::new(move |previous: Option<()>| {
        store.volume_rev.track();
        if previous.is_some() {
            let name = name.clone();
            leptos::task::spawn_local(async move {
                if let Ok(view) = api::volume_policy_get(&name).await {
                    sp_status.try_set(view.savepoints);
                    bk_status.try_set(view.backups);
                }
            });
        }
    });

    let for_volume = volume.clone();
    let build = move || -> Result<VolumePolicy, String> {
        let mut policy = VolumePolicy::new(&for_volume);
        policy.savepoints = SavePointPlan { enabled: sp.enabled.get_untracked(), every_hours: sp.every_hours("save point")?, retention: sp.retention("save points")? };
        let recipient = match encryption.kind.get_untracked() {
            EncryptionKind::Recipient => {
                let key = encryption.recipient.get_untracked().trim().to_string();
                if key.is_empty() {
                    return Err("Enter the public key that scheduled backups are encrypted to, or choose no encryption.".to_string());
                }
                key
            }
            _ => String::new(),
        };
        policy.backups = BackupPlan {
            enabled: bk.enabled.get_untracked(),
            every_hours: bk.every_hours("backup")?,
            retention: bk.retention("backups")?,
            compression: compression.get_untracked(),
            recipient,
            target: BackupTarget { local: target.local.get_untracked(), registry: target.registry.get_untracked().trim().to_string() },
        };
        policy.before_change = BeforeChange { enabled: before_enabled.get_untracked(), keep: parse_whole(&before_keep.get_untracked(), "The number of automatic save points to keep")? };
        policy.quiesce = quiesce.checked()?;
        policy.validate()?;
        Ok(policy)
    };

    // Saves the form; "Run now" saves first so that the run is what the form shows.
    let run_volume = volume.clone();
    let save = Callback::new(move |then: Option<PlanKind>| {
        let policy = match build() {
            Ok(policy) => policy,
            Err(e) => {
                error.set(Some(e));
                return;
            }
        };
        saving.set(true);
        error.set(None);
        let volume = run_volume.clone();
        let scope = store.engine_scope();
        leptos::task::spawn_local(async move {
            match api::volume_policy_set(&policy).await {
                Ok(view) => {
                    sp_status.try_set(view.savepoints);
                    bk_status.try_set(view.backups);
                    match then {
                        None => store.toast(ToastKind::Ok, "Schedule saved"),
                        Some(_) if store.engine_scope() != scope => store.toast(ToastKind::Info, "Schedule saved. Run skipped because the engine changed."),
                        Some(plan) => {
                            if let Err(e) = api::volume_policy_run(&volume, plan).await {
                                error.try_set(Some(e));
                            }
                        }
                    }
                }
                Err(e) => {
                    error.try_set(Some(e));
                }
            }
            saving.try_set(false);
        });
    });
    let job_running = {
        let volume = volume.clone();
        Signal::derive(move || saving.get() || store.volume_jobs.with(|jobs| busy_volume(jobs, &volume)))
    };

    view! {
        <div class="vd-schedule">
            {note("info", "clock", "Schedules run while Container Desktop is open and this engine is selected and connected. Missed runs are picked up when it reconnects.")}

            <PlanCard title="Save points" icon="history" form=sp status=sp_status.into() busy=job_running run=Callback::new(move |_| save.run(Some(PlanKind::SavePoints))) noun="save points">
                <p class="field-hint">"Quick copies inside the engine, the best way to undo a mistake."</p>
            </PlanCard>

            <PlanCard title="Backups" icon="database" form=bk status=bk_status.into() busy=job_running run=Callback::new(move |_| save.run(Some(PlanKind::Backups))) noun="backups">
                <TargetPicker state=target/>
                <CompressionPicker value=compression/>
                <EncryptionPicker state=encryption passphrase=false/>
                <p class="field-hint">"Scheduled backups run unattended, so they cannot ask for a passphrase. They can be encrypted to a public key. Keep the matching secret key somewhere safe: it is needed to restore."</p>
            </PlanCard>

            <div class="card vd-plan">
                <div class="card-head row-between">
                    <h3><Icon name="shield" size=16/>" Before changes"</h3>
                    <button class="switch" role="switch" aria-label="Save point before changes" aria-checked=move || before_enabled.get().to_string() class:on=move || before_enabled.get() on:click=move |_| before_enabled.update(|e| *e = !*e)></button>
                </div>
                <p class="muted">"Take a save point before the first change in the Files tab and before this volume is deleted. Restores and imports always take one, whatever this setting says."</p>
                <div class="vd-fields">
                    <label class="vd-number">"Keep the newest"<input class="input" type="number" min="1" max="100" prop:value=move || before_keep.get() on:input=move |ev| before_keep.set(event_target_value(&ev))/>"of them"</label>
                </div>
            </div>

            <div class="card vd-plan">
                <div class="card-head"><h3><Icon name="layers" size=16/>" Containers during scheduled copies"</h3></div>
                <QuiescePicker state=quiesce volume=volume.clone()/>
            </div>

            <FormError error=error/>
            <div class="vd-save">
                <button class="btn primary" disabled=move || saving.get() on:click=move |_| save.run(None)><Icon name="check" size=15/>{move || if saving.get() { "Saving…" } else { "Save schedule" }}</button>
            </div>
        </div>
    }
}

#[component]
fn PlanCard(
    title: &'static str,
    icon: &'static str,
    form: PlanForm,
    status: Signal<PlanStatus>,
    busy: Signal<bool>,
    run: Callback<()>,
    noun: &'static str,
    children: Children,
) -> impl IntoView {
    let enabled = form.enabled;
    let select_value = move || if form.custom.get() { "custom".to_string() } else { form.every.get() };
    let on_select = move |ev: leptos::ev::Event| {
        let picked = event_target_value(&ev);
        if picked == "custom" {
            form.custom.set(true);
        } else {
            form.custom.set(false);
            form.every.set(picked);
        }
    };
    view! {
        <div class="card vd-plan" class:off=move || !enabled.get()>
            <div class="card-head row-between">
                <h3><Icon name=icon size=16/>{format!(" {title}")}</h3>
                <button class="switch" role="switch" aria-label=format!("Schedule {noun}") aria-checked=move || enabled.get().to_string() class:on=move || enabled.get() on:click=move |_| enabled.update(|e| *e = !*e)></button>
            </div>
            <div class="vd-fields">
                <label class="vd-number">
                    "Run"
                    <select class="input" prop:value=select_value on:change=on_select>
                        {EVERY_PRESETS.iter().map(|(hours, label)| view! { <option value=hours.to_string()>{*label}</option> }).collect_view()}
                        <option value="custom">"Custom…"</option>
                    </select>
                </label>
                {move || form.custom.get().then(|| view! {
                    <label class="vd-number">"every"<input class="input" type="number" min="1" max=MAX_EVERY_HOURS prop:value=move || form.every.get() on:input=move |ev| form.every.set(event_target_value(&ev))/>"hours"</label>
                })}
            </div>
            <div class="vd-fields">
                <label class="vd-number">"Keep the newest"<input class="input" type="number" min="1" max="1000" prop:value=move || form.keep_last.get() on:input=move |ev| form.keep_last.set(event_target_value(&ev))/>{noun}</label>
                <label class="vd-number">"and remove older ones after"<input class="input" type="number" min="0" max="3650" prop:value=move || form.max_age.get() on:input=move |ev| form.max_age.set(event_target_value(&ev))/>"days (0 = never)"</label>
            </div>
            <p class="field-hint">{move || format!("Only {noun} created by this schedule are removed. Manual save points and exported files are never deleted, and the newest {} always stay.", form.keep_last.get().trim())}</p>
            {children()}
            <PlanStatusView status=status enabled=enabled.into()/>
            <div class="vd-plan-run">
                <button class="btn" disabled=move || busy.get() || status.with(|s| s.running) title="Saves the schedule and runs it now" on:click=move |_| run.run(())>
                    <Icon name="play" size=14/>"Run now"
                </button>
            </div>
        </div>
    }
}

#[component]
fn PlanStatusView(status: Signal<PlanStatus>, enabled: Signal<bool>) -> impl IntoView {
    view! {
        <div class="vd-status">
            <div class="vd-status-line">
                <span class="faint">"Last run"</span>
                {move || match status.with(|s| (s.last_run, s.last_ok)) {
                    (Some(ts), ok) => {
                        let failed = status.with(|s| !s.last_error.is_empty());
                        view! { <span>{when(ts)}<span class=if failed { "badge bad" } else { "badge ok" }>{if failed { "failed" } else { "succeeded" }}</span>{ok.filter(|_| failed).map(|ok| view! { <span class="faint">" · last success "{when(ok)}</span> })}</span> }.into_any()
                    }
                    (None, _) => view! { <span class="faint">"never"</span> }.into_any(),
                }}
            </div>
            {move || status.with(|s| (!s.last_error.is_empty()).then(|| s.last_error.clone())).map(|e| view! {
                <div class="vd-note bad"><Icon name="alert" size=15/><span>{e}</span></div>
            })}
            {move || status.with(|s| s.failures > 1).then(|| view! {
                <div class="vd-status-line"><span class="faint">"Failures in a row"</span><span>{status.with(|s| s.failures)}</span></div>
            })}
            <div class="vd-status-line"><span class="faint">"Next"</span><span>{move || status.with(|s| next_text(s, enabled.get(), now_secs()))}</span></div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_whole_and_trimmed() {
        assert_eq!(parse_whole(" 12 ", "x"), Ok(12));
        assert_eq!(parse_whole("0", "x"), Ok(0));
        assert_eq!(parse_whole("", "The interval").unwrap_err(), "The interval has to be a whole number.");
        assert!(parse_whole("1.5", "x").is_err());
        assert!(parse_whole("-1", "x").is_err());
    }

    #[test]
    fn the_next_run_depends_on_whether_the_plan_is_on() {
        let status = PlanStatus { next_run: Some(10_000 + 3 * 3600), ..Default::default() };
        assert_eq!(next_text(&status, true, 10_000), "Next run in 3 h");
        assert_eq!(next_text(&status, false, 10_000), "Off");
        let running = PlanStatus { running: true, ..status.clone() };
        assert_eq!(next_text(&running, false, 10_000), "Running now");
        assert_eq!(next_text(&PlanStatus { next_run: Some(9_000), ..Default::default() }, true, 10_000), "Next run due now");
    }
}

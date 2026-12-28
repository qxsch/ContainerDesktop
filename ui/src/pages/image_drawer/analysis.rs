use super::*;

mod text;
pub(super) use text::PathReview;

fn checks(d: &ImageDetail, reports: Option<&ImageReports>) -> Vec<(&'static str, bool, String)> {
    let versioned = d.repo_tags.iter().any(|tag| {
        tag.rsplit('/')
            .next()
            .and_then(|name| name.rsplit_once(':'))
            .is_some_and(|(_, tag)| !matches!(tag, "" | "latest" | "<none>"))
    });
    let non_root = d
        .user
        .split(':')
        .next()
        .is_some_and(|user| !user.is_empty() && !user.eq_ignore_ascii_case("root") && !user.bytes().all(|b| b == b'0'));
    let metadata = ["org.opencontainers.image.source", "org.opencontainers.image.revision"]
        .iter()
        .all(|k| d.labels.get(*k).is_some_and(|s| !s.trim().is_empty()));
    let inventory = reports.and_then(|r| r.inventory_for(&d.id));
    let mut result = vec![
        (
            "Tag",
            versioned,
            if versioned {
                "Non-latest tag present"
            } else {
                "Add an explicit release tag"
            }
            .into(),
        ),
        (
            "Platform",
            !d.os.is_empty() && !d.architecture.is_empty(),
            format!("Confirm target OS and architecture: {}", platform_of(d)),
        ),
        (
            "Provenance",
            metadata,
            if metadata {
                "OCI source and revision recorded"
            } else {
                "Add OCI source and revision labels"
            }
            .into(),
        ),
        (
            "Runtime user",
            non_root,
            if non_root {
                format!("Configured as {}", d.user)
            } else {
                "Default or root user; review privileges".into()
            },
        ),
        (
            "SBOM",
            inventory.is_some(),
            inventory
                .map(|s| format!("Syft · {}", fmt::count(s.packages.len() as u64, "package")))
                .unwrap_or_else(|| "Generate a Syft inventory".into()),
        ),
    ];
    for (source, label) in [("trivy", "Trivy"), ("grype", "Grype")] {
        let Some(scan) = reports.and_then(|r| r.verified_scan(&d.id, source)) else {
            result.push((label, false, "No verified scan for this image".into()));
            continue;
        };
        let counts = SeverityCounts::of(&scan.findings);
        result.push((
            label,
            counts.critical + counts.high == 0,
            format!(
                "{} critical, {} high · {}",
                counts.critical,
                counts.high,
                fmt::ago_unix(scan.generated.parse().unwrap_or_default())
            ),
        ));
    }
    result
}

pub(super) fn readiness(d: &ImageDetail, reports: Option<&ImageReports>, loaded: bool) -> impl IntoView {
    let rows = checks(d, reports);
    let review = rows.iter().filter(|(_, ok, _)| !ok).count();
    let status = if !loaded {
        "Reading reports…".into()
    } else {
        format!("{review} to review")
    };
    view! {
        <details class="ia-box">
            <summary>"Publishing readiness"<span class="muted">{status}</span></summary>
            <p class="muted">"Advisory local checks only. Review scan dates and registry policy separately. Nothing is uploaded."</p>
            {loaded.then(|| rows.into_iter().map(|(label, ok, message)| view! {
                <div class="ia-check">
                    <span class=if ok { "badge ok" } else { "badge warn" }>{if ok { "Pass" } else { "Review" }}</span>
                    <strong>{label}</strong><span class="muted">{message}</span>
                </div>
            }).collect_view())}
        </details>
    }
}

pub(super) fn efficiency(total: u64, visible: u64) -> impl IntoView {
    let hidden = total.saturating_sub(visible);
    let ratio = (total > 0).then(|| visible as f64 * 100.0 / total as f64);
    let headline = ratio
        .map(|r| format!("{} visible", fmt::percent(r)))
        .unwrap_or_else(|| "No file bytes".into());
    view! {
        <section class="ia-box">
            <div class="ia-row"><strong>"Image efficiency"</strong><span class="num">{headline}</span></div>
            <div class="ia-meter"><i style=format!("width:{}%", ratio.unwrap_or(0.0))></i></div>
            <div class="ia-row">
                <span title=format!("{visible} bytes")><span class="ia-plus">"● "</span>{fmt::bytes_si(visible as f64)}" visible"</span>
                <span title=format!("{hidden} bytes")><span class="ia-warn">"● "</span>{fmt::bytes_si(hidden as f64)}" overwritten or deleted"</span>
            </div>
            <small class="muted">"Uncompressed file bytes, not reclaimable disk space."</small>
        </section>
    }
}

#[component]
pub(super) fn Tools(id: String, #[prop(optional)] other: Option<String>) -> impl IntoView {
    let result: Loaded<String> = RwSignal::new(None);
    let busy = RwSignal::new(false);
    let comparing = other.is_some();
    let button = move |tool: &'static str, label: &'static str| {
        let (id, other) = (id.clone(), other.clone());
        view! {
            <button class="btn sm" disabled=move || busy.get() on:click=move |_| {
                let (id, other) = (id.clone(), other.clone());
                busy.set(true);
                result.set(None);
                leptos::task::spawn_local(async move {
                    let report = api::image_analysis_tool(&id, other.as_deref(), tool).await;
                    result.try_set(Some(report.map_err(|e| format!("{tool}: {e}"))));
                    busy.try_set(false);
                });
            }>{label}</button>
        }
    };
    view! {
        <details class="ia-box">
            <summary>{if comparing { "Dredge file comparison" } else { "Dive and Dredge" }}<span class="muted">"Optional"</span></summary>
            <p class="muted">"Requires the selected CLI on PATH. Dive reads the cached archive. Dredge uses the selected Docker engine."</p>
            <div class="ia-row">
                {(!comparing).then(|| button("dive", "Dive efficiency"))}
                {button("dredge", if comparing { "Compare files with Dredge" } else { "Dredge root listing" })}
                {move || busy.get().then_some("Analyzing…")}
            </div>
            {move || result.get().map(|r| match r {
                Ok(text) => view! { <pre class="ia-output">{text}</pre> }.into_any(),
                Err(e) => view! { <p class="ia-warn">{e}</p> }.into_any(),
            })}
        </details>
    }
}

#[component]
pub(super) fn CompareTab(id: String, history: RwSignal<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let other = store.image_compare_with;
    let base = id.clone();
    let choices = Memo::new(move |_| {
        store.images.with(|list| {
            list.iter()
                .filter(|i| i.id != base)
                .map(|i| (i.id.clone(), image_label(i)))
                .collect::<Vec<_>>()
        })
    });
    let refresh = RwSignal::new(0u32);
    view! {
        <div class="section-title">"Compare local images"</div>
        <div class="ia-row">
            <select class="input" aria-label="Compare with image" prop:value=move || other.get()
                on:change=move |ev| other.set(event_target_value(&ev))>
                <option value="">"Choose a second image…"</option>
                {move || choices.get().into_iter().map(|(key, label)| {
                    let text = format!("{label} · {}", short_id(&key));
                    view! { <option selected=other.get() == key value=key>{text}</option> }
                }).collect_view()}
            </select>
            <button class="btn sm" title="Refresh saved reports" disabled=move || other.get().is_empty()
                on:click=move |_| refresh.update(|n| *n += 1)><Icon name="refresh" size=14/>"Refresh"</button>
        </div>
        {move || {
            refresh.track();
            let target = other.get();
            if target.is_empty() {
                let message = if choices.with(Vec::is_empty) { "No other image on this engine." }
                    else { "Choose an image to see what changed from the open image. No scans or pulls are started." };
                return view! { <p class="muted">{message}</p> }.into_any();
            }
            if !choices.with(|list| list.iter().any(|(id, _)| id == &target)) {
                return view! { <p class="ia-warn">"The second image is no longer available."</p> }.into_any();
            }
            view! { <Comparison id=id.clone() other=target history=history/> }.into_any()
        }}
    }
}

#[component]
fn Comparison(id: String, other: String, history: RwSignal<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let result: Loaded<ImageComparison> = RwSignal::new(None);
    let path = RwSignal::new(String::new());
    let initial_path = history.get_untracked();
    {
        let (id, other) = (id.clone(), other.clone());
        leptos::task::spawn_local(async move {
            result.try_set(Some(api::image_compare(&id, &other).await));
        });
    }
    move || match result.get() {
        None => skeleton_rows(5).into_any(),
        Some(Err(e)) => empty_state("alert", "Cannot compare images", e).into_any(),
        Some(Ok(c)) => {
            let (left, right) = (c.base.id.clone(), c.target.id.clone());
            let delta = if c.target.size >= c.base.size {
                format!("+{}", fmt::bytes_si((c.target.size - c.base.size) as f64))
            } else {
                format!("−{}", fmt::bytes_si((c.base.size - c.target.size) as f64))
            };
            let summary = |side: &'static str, image: &ImageSnapshot| {
                view! {
                    <div class="ia-box">
                        <strong>{side}" · "<span class="mono" title=image.id.clone()>{short_id(&image.id)}</span></strong>
                        <div class="muted">{image.platform.clone()}" · "{fmt::bytes_si(image.size as f64)}</div>
                    </div>
                }
            };
            view! {
                <div class="ia-columns">{summary("Before", &c.base)}{summary("After", &c.target)}</div>
                <div class="ia-row">
                    <strong>{format!("{delta} · {} shared base layers", c.shared_base())}</strong>
                    <button class="btn sm" on:click=move |_| store.open_image_comparison(right.clone(), left.clone())>"Swap images"</button>
                </div>
                {layer_diff(&c)}
                <PathReview id=id.clone() other=other.clone() path=path initial=initial_path.clone()/>
                <Tools id=id.clone() other=other.clone()/>
                <div class="section-title">"Saved reports"</div>
                <p class="muted">"Compares package versions and advisory/package pairs per scanner. A removed finding is not proof of a fix; scan dates and databases may differ."</p>
                {c.reports.into_iter().map(report_delta).collect_view()}
            }.into_any()
        }
    }
}

fn layer_diff(c: &ImageComparison) -> impl IntoView {
    use std::collections::BTreeSet;
    let (base, target) = (&c.base.layers, &c.target.layers);
    let before: BTreeSet<_> = base.iter().collect();
    let after: BTreeSet<_> = target.iter().collect();
    let shared = c.shared_base();
    let cell = |digest: Option<&String>, class: &'static str| {
        let digest = digest.cloned().unwrap_or_default();
        let text = if digest.is_empty() { "—".into() } else { short_id(&digest) };
        view! { <span class=class title=digest>{text}</span> }
    };
    view! {
        <details class="ia-box" open>
            <summary>"Layers in build order"<span class="muted">{format!("{} → {}", base.len(), target.len())}</span></summary>
            <div class="ia-row">
                <small class="muted">{format!("{} digests only before", before.difference(&after).count())}</small>
                <small class="muted">{format!("{} digests only after", after.difference(&before).count())}</small>
            </div>
            <div class="ia-scroll">
                {(0..base.len().max(target.len())).map(|i| {
                    let (a, b) = (base.get(i), target.get(i));
                    let same = a == b;
                    view! {
                        <div class="ia-layer mono">
                            <span class="muted">{format!("L{}", i + 1)}</span>
                            {cell(a, if a.is_some_and(|v| !after.contains(v)) { "ia-minus" } else { "" })}
                            <span>{if i < shared { "base" } else if same { "=" } else { "→" }}</span>
                            {cell(b, if b.is_some_and(|v| !before.contains(v)) { "ia-plus" } else { "" })}
                        </div>
                    }
                }).collect_view()}
            </div>
        </details>
    }
}

fn report_delta(r: ReportDelta) -> impl IntoView {
    let date = |ts: Option<String>| {
        ts.map(|s| fmt::ago_unix(s.parse().unwrap_or_default()))
            .unwrap_or_else(|| "unavailable".into())
    };
    let dates = format!("Before: {} · After: {}", date(r.base_time), date(r.target_time));
    let Some(changes) = r.changes else {
        return view! {
            <section class="ia-box">
                <strong>{r.source}" · incomplete"</strong>
                <div class="muted">{dates}</div>
                <small>"Matching inventories or verified scans from the same scanner are needed on both images."</small>
            </section>
        }
        .into_any();
    };
    let list = |rows: Vec<String>, count: usize, sign: &'static str, class: &'static str| {
        let truncated = rows.len() < count;
        let shown = rows.len();
        view! {
            <div class=class>
                {rows.into_iter().map(|row| view! { <div class="mono">{sign}" "{row}</div> }).collect_view()}
                {truncated.then(|| format!("Showing {shown} of {count}"))}
            </div>
        }
    };
    let mix = |label: &'static str, counts: SeverityCounts| {
        view! {
            <div>
                <strong>{label}" · "{counts.total()}</strong>
                {severity_bar(counts)}
                <div class="sev-legend small">{severity_legend(counts)}</div>
            </div>
        }
    };
    view! {
        <details class="ia-box">
            <summary>{r.source}<span class="ia-minus">{changes.removed_count}" removed"</span><span class="ia-plus">{changes.added_count}" added"</span></summary>
            <p class="muted">{dates}</p>
            {r.severity.map(|(a, b)| view! { <div class="ia-columns">{mix("Before", a)}{mix("After", b)}</div> })}
            <div class="ia-scroll">
                {list(changes.removed, changes.removed_count, "−", "ia-minus")}
                {list(changes.added, changes.added_count, "+", "ia-plus")}
            </div>
        </details>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_does_not_pass_registry_ports_root_or_unverified_scans() {
        let mut d = ImageDetail {
            id: "base".into(),
            repo_tags: vec!["host:5000/app".into(), "app:latest".into()],
            user: "0:123".into(),
            ..Default::default()
        };
        let reports = ImageReports {
            image_id: "base".into(),
            scans: vec![VulnerabilityReport {
                source: "trivy".into(),
                image_id: "base".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let passed = |d: &ImageDetail| {
            checks(d, Some(&reports))
                .into_iter()
                .filter_map(|(label, ok, _)| ok.then_some(label))
                .collect::<Vec<_>>()
        };
        assert!(passed(&d).is_empty());
        d.repo_tags.push("host:5000/app:1".into());
        d.user = "1001".into();
        assert_eq!(passed(&d), ["Tag", "Runtime user"]);
    }
}

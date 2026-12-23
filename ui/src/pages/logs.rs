//! The log viewer shared by the container drawer and Compose projects: structured JSON and logfmt records,
//! severity filters, field search and folded stack traces, over one container or several merged.

use crate::api;
use crate::components::*;
use crate::data;
use crate::fmt;
use crate::logparse::{self, Assembler, Entry, Format, Level, Query};
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::HashSet;
use std::rc::Rc;

const MAX_ENTRIES: usize = 5000;
const VISIBLE_ENTRIES: usize = 1500;

#[derive(Debug, Clone, PartialEq)]
pub enum LogSource {
    Container(String),
    /// Several containers as one timeline, each line tagged with its label.
    Merged(Vec<LogTarget>),
}

#[derive(Default)]
struct StreamState {
    stream: Option<String>,
    disposed: bool,
    generation: u64,
    assembler: Assembler,
}

#[derive(Clone, Copy)]
struct Ctx {
    expanded: RwSignal<HashSet<u64>>,
    query: RwSignal<String>,
    structured: RwSignal<bool>,
    has_levels: Memo<bool>,
}

fn source_color(label: &str) -> &'static str {
    let hash = label.bytes().fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    crate::charts::color(hash as usize % 8)
}

fn short_ts(ts: &str) -> String {
    ts.replace('T', " ").chars().take(23).collect()
}

fn add_filter(query: RwSignal<String>, filter: String) {
    query.update(|q| {
        if !q.split_whitespace().any(|t| t == filter) {
            if !q.trim().is_empty() {
                q.push(' ');
            }
            q.push_str(&filter);
        }
    });
}

#[component]
pub fn LogViewer(#[prop(into)] source: Signal<LogSource>) -> impl IntoView {
    let store = expect_context::<Store>();
    let entries: RwSignal<Vec<Entry>> = RwSignal::new(Vec::new());
    let query = RwSignal::new(String::new());
    let hidden = RwSignal::new(HashSet::<Level>::new());
    let service = RwSignal::new(String::new());
    let structured = RwSignal::new(load_pref("cd.logs_structured").as_deref() != Some("0"));
    let follow = RwSignal::new(true);
    let wrap = RwSignal::new(false);
    let timestamps = RwSignal::new(false);
    let ended = RwSignal::new(false);
    let expanded = RwSignal::new(HashSet::<u64>::new());
    let state = StoredValue::new_local(StreamState::default());
    let view_ref = NodeRef::<leptos::html::Div>::new();

    let stop_stream = move || {
        if let Some(stream_id) = state.try_update_value(|s| s.stream.take()).flatten() {
            data::unsubscribe_logs(&stream_id);
            leptos::task::spawn_local(async move {
                let _ = api::stop_logs(&stream_id).await;
            });
        }
    };

    Effect::new(move |_| {
        let with_ts = timestamps.get();
        let source = source.get();
        stop_stream();
        let generation = state
            .try_update_value(|s| {
                s.generation += 1;
                s.assembler = Assembler::default();
                s.generation
            })
            .unwrap_or_default();
        entries.set(Vec::new());
        expanded.set(HashSet::new());
        ended.set(false);
        if matches!(&source, LogSource::Merged(targets) if targets.is_empty()) {
            ended.set(true);
            return;
        }
        leptos::task::spawn_local(async move {
            let opened = match &source {
                LogSource::Container(id) => api::start_logs(id, Some(400), with_ts).await,
                LogSource::Merged(targets) => api::start_merged_logs(targets, Some(200), with_ts).await,
            };
            match opened {
                Ok(stream_id) => {
                    if state.try_with_value(|s| s.disposed || s.generation != generation).unwrap_or(true) {
                        let _ = api::stop_logs(&stream_id).await;
                        return;
                    }
                    let sink: Rc<dyn Fn(LogBatch)> = Rc::new(move |batch: LogBatch| {
                        if batch.ended {
                            ended.set(true);
                        }
                        if batch.lines.is_empty() {
                            return;
                        }
                        let Some(mut assembler) = state.try_update_value(|s| std::mem::take(&mut s.assembler)) else { return };
                        entries.update(|v| {
                            for line in batch.lines {
                                assembler.push(v, line);
                            }
                            if v.len() > MAX_ENTRIES {
                                let excess = v.len() - MAX_ENTRIES;
                                v.drain(..excess);
                            }
                        });
                        state.update_value(|s| s.assembler = assembler);
                    });
                    data::subscribe_logs(&stream_id, sink);
                    state.update_value(|s| s.stream = Some(stream_id));
                }
                Err(e) => store.toast(ToastKind::Bad, format!("Could not open logs: {e}")),
            }
        });
    });

    on_cleanup(move || {
        state.try_update_value(|s| s.disposed = true);
        stop_stream();
    });

    let counts = Memo::new(move |_| {
        entries.with(|v| {
            let mut counts = [0usize; 5];
            for e in v {
                let i = Level::BUCKETS.iter().position(|b| *b == e.level.bucket()).unwrap_or(4);
                counts[i] += 1;
            }
            counts
        })
    });
    let has_levels = Memo::new(move |_| counts.with(|c| c[..4].iter().any(|n| *n > 0)));
    // What the parser found, so users can trust the structure it shows.
    let summary = Memo::new(move |_| {
        entries.with(|v| {
            let json = v.iter().filter(|e| e.format == Format::Json).count();
            let logfmt = v.iter().filter(|e| e.format == Format::Logfmt).count();
            let traces = v.iter().filter(|e| !e.trace.is_empty()).count();
            let mut parts = Vec::new();
            if json > 0 {
                parts.push(format!("{json} JSON"));
            }
            if logfmt > 0 {
                parts.push(format!("{logfmt} logfmt"));
            }
            if traces > 0 {
                parts.push(format!("{traces} stack trace{}", if traces == 1 { "" } else { "s" }));
            }
            parts.join(" · ")
        })
    });
    let services = Memo::new(move |_| match source.get() {
        LogSource::Merged(targets) => targets.into_iter().map(|t| t.label).collect::<Vec<_>>(),
        LogSource::Container(_) => Vec::new(),
    });
    let parsed = Memo::new(move |_| Query::parse(&query.get()));
    let filtered = Memo::new(move |_| !parsed.with(Query::is_empty) || hidden.with(|h| !h.is_empty()) || service.with(|s| !s.is_empty()));
    let visible = Memo::new(move |_| {
        let query = parsed.get();
        let hidden = hidden.get();
        let service = service.get();
        entries.with(|v| {
            let mut out: Vec<Entry> = v
                .iter()
                .rev()
                .filter(|e| !hidden.contains(&e.level.bucket()))
                .filter(|e| service.is_empty() || e.source.as_deref() == Some(service.as_str()))
                .filter(|e| query.is_empty() || e.matches(&query))
                .take(VISIBLE_ENTRIES)
                .cloned()
                .collect();
            out.reverse();
            out
        })
    });

    Effect::new(move |_| {
        visible.track();
        if follow.get_untracked() {
            request_animation_frame(move || {
                if let Some(el) = view_ref.get_untracked() {
                    el.set_scroll_top(el.scroll_height());
                }
            });
        }
    });

    let copy_visible = move |_| {
        let text = visible.with_untracked(|v| v.iter().map(Entry::plain_text).collect::<Vec<_>>().join("\n"));
        api::copy_text(&text);
        store.toast(ToastKind::Info, if filtered.get_untracked() { "Matching lines copied" } else { "Logs copied" });
    };
    let clear_filters = move |_| {
        query.set(String::new());
        hidden.set(HashSet::new());
        service.set(String::new());
    };
    let ctx = Ctx { expanded, query, structured, has_levels };

    view! {
        <div class="log-toolbar">
            <div class="input-wrap log-search">
                <Icon name="search" size=15/>
                <input class="input" style="height:30px" placeholder="Search, or key=value · level=error" title="Words must all appear. key=value matches a field of JSON or logfmt records; level=, service= filter by severity and service."
                    prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                {move || (!query.with(String::is_empty)).then(|| view! {
                    <button class="input-clear" title="Clear search" on:click=move |_| query.set(String::new())><Icon name="x" size=13/></button>
                })}
            </div>
            {move || (!services.with(Vec::is_empty)).then(|| view! {
                <select class="input select" style="height:30px;width:auto" prop:value=move || service.get() on:change=move |ev| service.set(event_target_value(&ev))>
                    <option value="">"All services"</option>
                    {services.get().into_iter().map(|s| view! { <option value=s.clone()>{s.clone()}</option> }).collect_view()}
                </select>
            })}
            <button class=move || if follow.get() { "btn sm primary" } else { "btn sm" } title="Keep the newest lines in view" on:click=move |_| {
                let next = !follow.get_untracked();
                follow.set(next);
                if next {
                    if let Some(el) = view_ref.get_untracked() {
                        el.set_scroll_top(el.scroll_height());
                    }
                }
            }><Icon name="arrow-down" size=14/>"Follow"</button>
            <button class=move || if structured.get() { "btn sm primary" } else { "btn sm" } title="Recognise JSON and logfmt records, severities and stack traces" on:click=move |_| {
                let next = !structured.get_untracked();
                structured.set(next);
                save_pref("cd.logs_structured", if next { "1" } else { "0" });
            }><Icon name="braces" size=14/>"Structured"</button>
            <button class=move || if wrap.get() { "btn sm primary" } else { "btn sm" } on:click=move |_| wrap.update(|w| *w = !*w)>"Wrap"</button>
            <button class=move || if timestamps.get() { "btn sm primary" } else { "btn sm" } title="Show the engine's timestamp of every line" on:click=move |_| timestamps.update(|t| *t = !*t)><Icon name="clock" size=14/>"Time"</button>
            <span style="flex:1"></span>
            <span class="faint num" style="font-size:12px">{move || {
                let total = entries.with(Vec::len);
                if filtered.get() { format!("{} of {total}", visible.with(Vec::len)) } else { format!("{total} {}", if total == 1 { "entry" } else { "entries" }) }
            }}</span>
            <button class="btn sm ghost icon-only" title="Copy the lines shown" on:click=copy_visible><Icon name="copy" size=14/></button>
            <button class="btn sm ghost icon-only" title="Clear" on:click=move |_| {
                entries.set(Vec::new());
                expanded.set(HashSet::new());
            }><Icon name="trash" size=14/></button>
        </div>
        {move || structured.get().then(|| view! {
            <div class="log-levels">
                {Level::BUCKETS.iter().enumerate().map(|(i, bucket)| {
                    let bucket = *bucket;
                    let off = move || hidden.with(|h| h.contains(&bucket));
                    view! {
                        <button class=move || format!("lv-chip {}{}", bucket.class(), if off() { " off" } else { "" })
                            style:display=move || if counts.with(|c| c[i]) == 0 { "none" } else { "" }
                            title="Click to hide or show · double-click to show only these"
                            on:click=move |_| hidden.update(|h| if !h.remove(&bucket) { h.insert(bucket); })
                            on:dblclick=move |_| hidden.set(Level::BUCKETS.iter().copied().filter(|b| *b != bucket).collect())>
                            <span class="lv-dot"></span>{bucket.bucket_name()}<span class="num">{move || counts.with(|c| c[i])}</span>
                        </button>
                    }
                }).collect_view()}
                <span style="flex:1"></span>
                <span class="faint" style="font-size:12px">{move || summary.get()}</span>
            </div>
        })}
        <div
            class=move || format!("log-view{}{}", if wrap.get() { " wrap" } else { "" }, if structured.get() { "" } else { " raw" })
            node_ref=view_ref
            on:scroll=move |_| {
                if let Some(el) = view_ref.get_untracked() {
                    let at_bottom = el.scroll_height() - el.scroll_top() - el.client_height() < 36;
                    if follow.get_untracked() != at_bottom {
                        follow.set(at_bottom);
                    }
                }
            }
        >
            <For each=move || visible.get() key=Entry::key let:entry>
                {entry_view(entry, ctx, store)}
            </For>
            {move || {
                if entries.with(Vec::is_empty) {
                    let text = if ended.get() { "No log output." } else { "Waiting for log output…" };
                    Some(view! { <div class="faint" style="padding:18px 16px">{text}</div> }.into_any())
                } else if visible.with(Vec::is_empty) {
                    Some(view! {
                        <div class="log-nomatch">
                            <span class="faint">"No lines match the filters."</span>
                            <button class="btn sm" on:click=clear_filters>"Clear filters"</button>
                        </div>
                    }.into_any())
                } else {
                    None
                }
            }}
        </div>
    }
}

fn entry_view(e: Entry, ctx: Ctx, store: Store) -> impl IntoView {
    let seq = e.seq;
    let foldable = !e.trace.is_empty() || e.pretty.is_some() || (e.format == Format::Logfmt && !e.fields.is_empty());
    let open = move || ctx.expanded.with(|x| x.contains(&seq));
    let class = {
        let base = format!("log-entry {}{}{}", e.level.class(), if e.stderr { " err" } else { "" }, if foldable { " foldable" } else { "" });
        move || if open() && ctx.structured.get() { format!("{base} open") } else { base.clone() }
    };
    let toggle = move |_| {
        if foldable && ctx.structured.get_untracked() {
            ctx.expanded.update(|x| {
                if !x.remove(&seq) {
                    x.insert(seq);
                }
            });
        }
    };
    let title = e.time.clone().map(|t| format!("Logged at {t}")).unwrap_or_default();
    let body = move || {
        let e = e.clone();
        if !ctx.structured.get() {
            return raw_view(e).into_any();
        }
        let ts = e.ts.as_deref().map(|ts| view! { <span class="ts">{short_ts(ts)}</span> });
        let source = e.source.clone().map(|s| view! { <span class="log-src" style=format!("color:{}", source_color(&s))>{s.clone()}</span> });
        let level = ctx.has_levels.get().then(|| view! { <span class=format!("lvl {}", e.level.class())>{e.level.label()}</span> });
        let message = match e.format {
            Format::Text => view! { <span class="msg" inner_html=fmt::ansi_to_html(&e.message)></span> }.into_any(),
            _ => view! { <span class="msg">{e.message.clone()}</span> }.into_any(),
        };
        let shown = 6;
        let more = e.fields.len().saturating_sub(shown);
        let fields = (!e.fields.is_empty()).then(|| view! {
            <span class="log-fields">
                {e.fields.iter().take(shown).map(|(k, v)| {
                    let filter = logparse::field_filter(k, v);
                    let value: String = if v.chars().count() > 60 { format!("{}…", v.chars().take(59).collect::<String>()) } else { v.clone() };
                    view! {
                        <button class="fchip" title=format!("Filter by {filter}") on:click=move |ev| {
                            ev.stop_propagation();
                            add_filter(ctx.query, filter.clone());
                        }><span class="k">{k.clone()}</span>"="<span class="v">{value}</span></button>
                    }
                }).collect_view()}
                {(more > 0).then(|| view! { <span class="faint">{format!("+{more}")}</span> })}
            </span>
        });
        let fold = (!e.trace.is_empty()).then(|| {
            let n = e.trace.iter().filter(|l| !l.trim().is_empty()).count();
            view! { <span class="log-fold"><Icon name="chevron-right" size=12/>{format!("{n} more line{}", if n == 1 { "" } else { "s" })}</span> }
        });
        let detail = open().then(|| detail_view(e.clone(), store));
        view! {
            <div class="log-line" on:click=toggle>
                {ts}{source}{level}
                <span class="log-body">{message}{fields}{fold}</span>
            </div>
            {detail}
        }
        .into_any()
    };
    view! { <div class=class title=title>{body}</div> }
}

/// The line exactly as it was logged, trace lines included.
fn raw_view(e: Entry) -> impl IntoView {
    let ts = e.ts.as_deref().map(short_ts);
    let source = e.source.clone();
    let line = move |text: AnyView| {
        view! {
            <div class="log-line">
                {ts.clone().map(|ts| view! { <span class="ts">{ts}</span> })}
                {source.clone().map(|s| view! { <span class="log-src" style=format!("color:{}", source_color(&s))>{s.clone()}</span> })}
                <span class="msg">{text}</span>
            </div>
        }
    };
    view! {
        {line(view! { <span inner_html=fmt::ansi_to_html(&e.raw)></span> }.into_any())}
        {e.trace.iter().map(|t| line(view! { <span>{t.clone()}</span> }.into_any())).collect_view()}
    }
}

fn detail_view(e: Entry, store: Store) -> impl IntoView {
    let text = e.plain_text();
    let trace = (!e.trace.is_empty()).then(|| view! {
        <div class="log-trace">
            {e.trace.iter().map(|l| view! { <div class=if logparse::library_frame(l) { "lib" } else { "" }>{if l.is_empty() { " ".to_string() } else { l.clone() }}</div> }).collect_view()}
        </div>
    });
    let fields = (e.format == Format::Logfmt && !e.fields.is_empty()).then(|| view! {
        <dl class="kv log-kv">
            {e.fields.iter().map(|(k, v)| view! { <dt class="mono">{k.clone()}</dt><dd class="mono">{v.clone()}</dd> }).collect_view()}
        </dl>
    });
    let json = e.pretty.as_deref().map(|p| view! { <pre class="log-json" inner_html=logparse::json_html(p)></pre> });
    view! {
        <div class="log-detail" on:click=|ev| ev.stop_propagation()>
            <div class="log-detail-head">
                <span class="badge">{e.format.label()}</span>
                {(e.level != Level::Unknown).then(|| view! { <span class=format!("lvl {}", e.level.class())>{e.level.label()}</span> })}
                {e.time.clone().map(|t| view! { <span class="faint mono">{t}</span> })}
                <span style="flex:1"></span>
                <button class="btn sm ghost" on:click=move |_| {
                    api::copy_text(&text);
                    store.toast(ToastKind::Info, "Entry copied");
                }><Icon name="copy" size=13/>"Copy"</button>
            </div>
            {trace}{fields}{json}
        </div>
    }
}

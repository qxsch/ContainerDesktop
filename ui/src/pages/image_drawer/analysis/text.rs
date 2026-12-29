use super::*;

#[component]
pub fn PathReview(
    id: String,
    path: RwSignal<String>,
    #[prop(optional)] other: Option<String>,
    #[prop(optional)] initial: String,
) -> impl IntoView {
    let comparing = other.is_some();
    let input = RwSignal::new(if comparing { initial } else { path.get_untracked() });
    let submit = move || path.set(input.get_untracked());
    view! {
        <section class="ia-box">
            <strong>{if comparing { "Compare a text file" } else { "Path history" }}</strong>
            <p class="muted">{if comparing { "Same path in both merged filesystems. UTF-8, up to 1 MiB and 2,000 lines per file." }
                else { "Enter a path or select the history icon next to a file in Files." }}</p>
            <div class="ia-row">
                <input class="input mono" aria-label="Image file path" placeholder="/etc/nginx/nginx.conf" prop:value=move || input.get()
                    on:input=move |ev| input.set(event_target_value(&ev))
                    on:keydown=move |ev| if ev.key() == "Enter" && !input.get_untracked().is_empty() { submit(); }/>
                <button class="btn sm" disabled=move || input.get().is_empty() on:click=move |_| submit()>
                    {if comparing { "Show diff" } else { "Show history" }}
                </button>
            </div>
            {move || {
                let p = path.get();
                if p.is_empty() { return ().into_any(); }
                if let Some(target) = &other {
                    view! { <TextDiff id=id.clone() other=target.clone() path=p/> }.into_any()
                } else {
                    view! { <History id=id.clone() path=p/> }.into_any()
                }
            }}
        </section>
    }
}

#[component]
fn History(id: String, path: String) -> impl IntoView {
    let result: Loaded<Vec<PathRevision>> = RwSignal::new(None);
    let pair = RwSignal::new(None::<(u32, u32)>);
    {
        let (id, path) = (id.clone(), path.clone());
        leptos::task::spawn_local(async move {
            result.try_set(Some(api::image_path_history(&id, &path).await));
        });
    }
    view! {
        <p class="mono">{path.clone()}</p>
        {move || match result.get() {
            None => skeleton_rows(2).into_any(),
            Some(Err(e)) => view! { <p class="ia-warn">{e}</p> }.into_any(),
            Some(Ok(rows)) if rows.is_empty() => view! { <p class="muted">"No recorded changes at this path."</p> }.into_any(),
            Some(Ok(rows)) => rows.iter().enumerate().map(|(i, r)| {
                let label = match r.change {
                    FsChange::Added => "Added",
                    FsChange::Deleted => "Deleted",
                    FsChange::Modified => "Modified",
                };
                let current = r.layer;
                let previous = i.checked_sub(1).map(|j| &rows[j]).filter(|prev| prev.kind == FsKind::File
                    && r.kind == FsKind::File && r.change == FsChange::Modified).map(|r| r.layer);
                view! {
                    <div class="ia-row ia-revision">
                        <span class="mono">{format!("L{}", current + 1)}</span>
                        <strong>{label}</strong>
                        <span class="muted">{(r.change != FsChange::Deleted).then(|| fmt::bytes_si(r.size as f64))}</span>
                        {previous.map(|p| view! {
                            <button class="btn sm" on:click=move |_| pair.set(Some((p, current)))>{format!("Diff L{} → L{}", p + 1, current + 1)}</button>
                        })}
                    </div>
                }
            }).collect_view().into_any(),
        }}
        {move || pair.get().map(|(before, after)| view! {
            <TextDiff id=id.clone() other=id.clone() path=path.clone() layers=(before, after)/>
        })}
    }
}

#[component]
fn TextDiff(id: String, other: String, path: String, #[prop(optional)] layers: Option<(u32, u32)>) -> impl IntoView {
    let result: Loaded<(Option<String>, Option<String>)> = RwSignal::new(None);
    let title = layers
        .map(|(a, b)| format!("L{} → L{}", a + 1, b + 1))
        .unwrap_or_else(|| path.clone());
    leptos::task::spawn_local(async move {
        let (left, right) = layers.unzip();
        result.try_set(Some(api::image_text_pair(&id, &other, &path, left, right).await));
    });
    view! {
        <p class="mono">{title}</p>
        {move || result.with(|res| match res {
            None => view! { <p class="muted">"Reading file versions from the image layers…"</p> }.into_any(),
            Some(Err(e)) => view! { <p class="ia-warn">{e.clone()}</p> }.into_any(),
            Some(Ok((None, None))) => view! { <p class="ia-warn">"Path not found in either image."</p> }.into_any(),
            Some(Ok((a, b))) if a == b => view! { <p class="muted">"Identical text."</p> }.into_any(),
            Some(Ok((a, b))) => {
                let note = if a.is_none() { "File added" } else if b.is_none() { "File removed" } else { "Before → After" };
                let rows = match line_diff(a.as_deref().unwrap_or(""), b.as_deref().unwrap_or("")) {
                    Err(e) => return view! { <p class="ia-warn">{e}</p> }.into_any(),
                    Ok(rows) => rows,
                };
                view! {
                    <small class="muted">{note}</small>
                    <div class="ia-scroll ia-diff">
                        {rows.into_iter().map(|(left, right, text)| {
                            let (class, marker) = if left == 0 { ("ia-plus", "+") } else if right == 0 { ("ia-minus", "-") } else { ("", " ") };
                            let number = |n: usize| if n == 0 { String::new() } else { n.to_string() };
                            let line = if let Some(s) = text.strip_suffix("\r\n") { format!("{s} ␍") }
                                else if let Some(s) = text.strip_suffix('\n') { s.to_string() } else { format!("{text} ⟨no newline⟩") };
                            view! { <div class=class><span>{number(left)}</span><span>{number(right)}</span><code>{marker}" "{line}</code></div> }
                        }).collect_view()}
                    </div>
                }.into_any()
            }
        })}
    }
}

/// A bounded longest common subsequence keeps insertions aligned. Zero denotes a missing side.
fn line_diff<'a>(a: &'a str, b: &'a str) -> Result<Vec<(usize, usize, &'a str)>, &'static str> {
    const LIMIT: usize = 2000;
    let left: Vec<_> = a.split_inclusive('\n').take(LIMIT + 1).collect();
    let right: Vec<_> = b.split_inclusive('\n').take(LIMIT + 1).collect();
    if left.len().max(right.len()) > LIMIT {
        return Err("Too many lines to compare. Each file must have at most 2,000 lines.");
    }
    let width = right.len() + 1;
    let mut lengths = vec![0u16; (left.len() + 1) * width];
    for i in (0..left.len()).rev() {
        for j in (0..right.len()).rev() {
            let k = i * width + j;
            lengths[k] = if left[i] == right[j] {
                1 + lengths[k + width + 1]
            } else {
                lengths[k + width].max(lengths[k + 1])
            };
        }
    }
    let mut rows = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < left.len() || j < right.len() {
        let k = i * width + j;
        if i < left.len() && j < right.len() && left[i] == right[j] {
            rows.push((i + 1, j + 1, left[i]));
            i += 1;
            j += 1;
        } else if j == right.len() || (i < left.len() && lengths[k + width] >= lengths[k + 1]) {
            rows.push((i + 1, 0, left[i]));
            i += 1;
        } else {
            rows.push((0, j + 1, right[j]));
            j += 1;
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligns_insertions_and_keeps_final_newline_changes() {
        let rows = line_diff("a\nb\nc", "a\nX\nb\nc\n").unwrap();
        assert_eq!(
            rows,
            [(1, 1, "a\n"), (0, 2, "X\n"), (2, 3, "b\n"), (3, 0, "c"), (0, 4, "c\n")]
        );
        assert_eq!(line_diff("", "α\r\n").unwrap(), [(0, 1, "α\r\n")]);
        assert!(line_diff(&"\n".repeat(2001), "").is_err());
    }
}

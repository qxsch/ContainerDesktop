//! A YAML editor: a text area with line numbers, colours, line alerts and suggestions.
//!
//! The text stays the caller's: the editor shows `value` and reports every change to `on_change`. It checks the YAML
//! syntax itself. What a valid document looks like is a [`Schema`]: it finds what is wrong with a document that
//! parses, and offers what could be typed next.
//!
//! The text area is laid over a coloured copy of its text, in the same font and line height, so the text, the
//! numbers and the marks scroll together in one scroll container.
mod complete;
mod compose;
mod docs;
mod edit;
mod highlight;
mod json;
mod kube;
mod lex;
mod locate;
mod schema;
mod shape;
mod syntax;

pub use compose::COMPOSE;
pub use kube::KUBERNETES;
pub use schema::{ends_with, FieldSchema, Finding, Level, Named, Schema};

use crate::components::Icon;
use leptos::prelude::*;
use schema::{Completion, Kind};
use std::sync::atomic::{AtomicUsize, Ordering};
use wasm_bindgen::JsCast;
use web_sys::HtmlTextAreaElement;

/// The metrics of the text, which the styles read as `--ce-lh`, `--ce-pad` and `--ce-padx`.
const LINE_PX: f64 = 20.0;
const PAD_Y: f64 = 10.0;
const PAD_X: f64 = 12.0;
/// The height of one suggestion, and how many show before the list scrolls.
const ROW_PX: f64 = 30.0;
const VISIBLE_ROWS: usize = 7;
/// Ten characters, measured to find out how wide one is.
const RULER: &str = "0000000000";

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

/// Where the list of suggestions hangs, relative to the editor.
#[derive(Clone, Copy, Default, PartialEq)]
struct Place {
    left: f64,
    top: f64,
    above: bool,
}

/// The selection of a text area as UTF-16 offsets, and whether the caret is at its start.
fn selection(el: &HtmlTextAreaElement) -> (usize, usize, bool) {
    let start = el.selection_start().ok().flatten().unwrap_or(0) as usize;
    let end = el.selection_end().ok().flatten().unwrap_or(start as u32) as usize;
    let backward = el.selection_direction().ok().flatten().is_some_and(|d| d == "backward");
    (start, end, backward)
}

/// Types `text` over the selection the way the user would, which keeps the undo history.
fn insert_text(el: &HtmlTextAreaElement, text: &str) -> bool {
    let Some(document) = el.owner_document() else { return false };
    let Ok(document) = document.dyn_into::<web_sys::HtmlDocument>() else { return false };
    let done = if text.is_empty() {
        document.exec_command("delete")
    } else {
        document.exec_command_with_show_ui_and_value("insertText", false, text)
    };
    done.unwrap_or(false)
}

#[component]
pub fn YamlEditor(
    /// The text.
    #[prop(into)]
    value: Signal<String>,
    /// Called with the whole text after every change.
    #[prop(into)]
    on_change: Callback<String>,
    /// What a valid document looks like. Without one, the editor checks the YAML syntax only.
    #[prop(optional)]
    schema: Option<&'static dyn Schema>,
    /// The id of the element that labels the editor.
    #[prop(optional)]
    labelled_by: &'static str,
    /// What a screen reader calls the editor, when no element labels it.
    #[prop(optional)]
    label: &'static str,
    /// How many lines are visible before the editor scrolls.
    #[prop(default = 14)]
    rows: usize,
    /// Shown while the editor is empty.
    #[prop(optional)]
    placeholder: &'static str,
    /// Stops the editing for as long as it is true.
    #[prop(optional, into)]
    disabled: Signal<bool>,
    /// More problems of a text that is valid YAML, for what only the owner of the text knows, such as the name of the
    /// file it is saved as. They are shown with the ones of the schema.
    #[prop(optional)]
    extra_check: Option<Callback<String, Vec<Finding>>>,
) -> impl IntoView {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = NodeRef::<leptos::html::Div>::new();
    let scroll = NodeRef::<leptos::html::Div>::new();
    let gutter_ref = NodeRef::<leptos::html::Div>::new();
    let ruler = NodeRef::<leptos::html::Span>::new();
    let textarea = NodeRef::<leptos::html::Textarea>::new();

    let focused = RwSignal::new(false);
    // The caret as a line and a column, both counted from 1.
    let caret = RwSignal::new((1usize, 1usize));
    let pop = RwSignal::new(None::<Completion>);
    let picked = RwSignal::new(0usize);
    let place = RwSignal::new(Place::default());
    let tab_moves = RwSignal::new(false);
    // The line and column that the list of suggestions hangs from.
    let anchor = StoredValue::new((1usize, 1usize));
    // Set while the editor changes the text itself, so that it does not offer suggestions for its own edits.
    let quiet = StoredValue::new(false);
    let composing = StoredValue::new(false);

    let findings = Memo::new(move |_| {
        value.with(|text| {
            // A schema that reads several documents (`---`) gets each one checked on its own.
            let several = schema.is_some_and(|s| s.documents());
            let syntax_error = if several { syntax::check_documents(text) } else { syntax::check(text) };
            let mut found = match syntax_error {
                Some(error) => vec![error],
                None => {
                    let mut found = schema.map(|s| s.validate(text)).unwrap_or_default();
                    if let Some(extra) = extra_check {
                        found.extend(extra.run(text.clone()));
                    }
                    found
                }
            };
            found.sort_by(|a, b| {
                a.line.unwrap_or(usize::MAX).cmp(&b.line.unwrap_or(usize::MAX)).then(b.level.cmp(&a.level))
            });
            found
        })
    });
    let lines = Memo::new(move |_| value.with(|text| text.split('\n').count()));
    let digits = Memo::new(move |_| lines.get().to_string().len().max(2));
    let current = Memo::new(move |_| focused.get().then(|| caret.get().0));
    let count = move |level: Level| findings.with(|f| f.iter().filter(|f| f.level == level).count());
    // The macro reads a `>` in an attribute as the end of the tag, so the conditions of the classes are named here.
    let has_errors = move || count(Level::Error) > 0;
    let has_warnings = move || count(Level::Error) == 0 && count(Level::Warning) > 0;
    let is_clean = move || findings.with(Vec::is_empty);

    // The text area shows `value`; it is only set when it differs, so that typing keeps its undo history.
    Effect::new(move |_| {
        let text = value.get();
        if let Some(el) = textarea.get() {
            if el.value() != text {
                el.set_value(&text);
            }
        }
    });

    let sync = move || {
        let Some(el) = textarea.get_untracked() else { return };
        let text = el.value();
        let (start, end, backward) = selection(&el);
        let at = lex::utf16_to_byte(&text, if backward { start } else { end });
        caret.set(lex::line_col(&text, at));
    };

    let char_width = move || {
        ruler.get_untracked().map_or(8.0, |r| (r.get_bounding_client_rect().width() / RULER.len() as f64).max(1.0))
    };

    // Scrolls the caret into view; a jump to a line puts it in the middle.
    let reveal = move |center: bool| {
        request_animation_frame(move || {
            let (Some(view), Some(gutter)) = (scroll.get_untracked(), gutter_ref.get_untracked()) else { return };
            let (line, col) = caret.get_untracked();
            let top = PAD_Y + (line as f64 - 1.0) * LINE_PX;
            let (scrolled, height) = (f64::from(view.scroll_top()), f64::from(view.client_height()));
            if top < scrolled || top + LINE_PX > scrolled + height {
                let target = if center {
                    top - height / 2.0
                } else if top < scrolled {
                    top - PAD_Y
                } else {
                    top + LINE_PX + PAD_Y - height
                };
                view.set_scroll_top(target.max(0.0) as i32);
            }
            let width = char_width();
            let x = PAD_X + (col as f64 - 1.0) * width;
            let (shifted, room) = (f64::from(view.scroll_left()), f64::from(view.client_width()) - f64::from(gutter.offset_width()));
            if x < shifted {
                view.set_scroll_left((x - 24.0).max(0.0) as i32);
            } else if x + width > shifted + room {
                view.set_scroll_left((x + width - room + 24.0) as i32);
            }
        });
    };

    // Changes the text the way the user would, so that undo works, and selects what the edit says.
    let apply = move |change: edit::Edit| {
        if disabled.get_untracked() {
            return;
        }
        let Some(el) = textarea.get_untracked() else { return };
        let before = el.value();
        let from = lex::byte_to_utf16(&before, change.from) as u32;
        let to = lex::byte_to_utf16(&before, change.to) as u32;
        let _ = el.focus();
        quiet.set_value(true);
        let _ = el.set_selection_range(from, to);
        if !insert_text(&el, &change.insert) {
            // Without editing commands the text is set directly, which gives up the undo history.
            let mut text = before;
            text.replace_range(change.from..change.to, &change.insert);
            el.set_value(&text);
            on_change.run(text);
        }
        quiet.set_value(false);
        let after = el.value();
        let start = (change.from + change.select.0).min(after.len());
        let end = (change.from + change.select.1).min(after.len());
        let _ = el.set_selection_range(lex::byte_to_utf16(&after, start) as u32, lex::byte_to_utf16(&after, end) as u32);
        sync();
        reveal(false);
    };

    let run = move |change: &dyn Fn(&str, usize, usize) -> edit::Edit| {
        let Some(el) = textarea.get_untracked() else { return };
        let text = el.value();
        let (start, end, _) = selection(&el);
        let (start, end) = (lex::utf16_to_byte(&text, start), lex::utf16_to_byte(&text, end));
        apply(change(&text, start, end));
    };

    // Hangs the list of suggestions below the word being typed, or above it when there is no room.
    let place_list = move || {
        let (Some(frame), Some(view), Some(gutter)) = (root.get_untracked(), scroll.get_untracked(), gutter_ref.get_untracked())
        else {
            return;
        };
        let (line, col) = anchor.get_value();
        let (frame_box, view_box) = (frame.get_bounding_client_rect(), view.get_bounding_client_rect());
        let x = view_box.left() - frame_box.left() + f64::from(gutter.offset_width()) + PAD_X + (col as f64 - 1.0) * char_width()
            - f64::from(view.scroll_left());
        let caret_top = PAD_Y + (line as f64 - 1.0) * LINE_PX - f64::from(view.scroll_top());
        let rows = pop.with_untracked(|p| p.as_ref().map_or(1, |c| c.items.len().max(1))).min(VISIBLE_ROWS);
        let height = rows as f64 * ROW_PX + 70.0;
        let window_height = web_sys::window().and_then(|w| w.inner_height().ok()).and_then(|h| h.as_f64()).unwrap_or(f64::MAX);
        let below = window_height - (view_box.top() + caret_top + LINE_PX);
        let above = below < height && view_box.top() + caret_top > below;
        let top = view_box.top() - frame_box.top() + caret_top + if above { -2.0 } else { LINE_PX + 2.0 };
        let left = x.clamp(0.0, (frame_box.width() - 280.0).max(0.0));
        place.set(Place { left, top, above });
    };

    // `notice` says "No suggestions" when a request finds none, and `explicit` asks for keys without a prefix.
    let suggest = move |explicit: bool, notice: bool| {
        let (Some(schema), Some(el)) = (schema, textarea.get_untracked()) else {
            pop.set(None);
            return;
        };
        if disabled.get_untracked() {
            pop.set(None);
            return;
        }
        let text = el.value();
        let (start, end, _) = selection(&el);
        let at = lex::utf16_to_byte(&text, start);
        let found = if start == end { schema.complete(&text, at, explicit) } else { None };
        match found {
            Some(c) => {
                anchor.set_value(lex::line_col(&text, c.from));
                picked.set(0);
                pop.set(Some(c));
                place_list();
            }
            None if explicit && notice && start == end => {
                anchor.set_value(lex::line_col(&text, at));
                picked.set(0);
                pop.set(Some(Completion { from: at, to: at, items: Vec::new() }));
                place_list();
            }
            None => pop.set(None),
        }
    };

    let accept = move |index: usize| {
        let Some(c) = pop.get_untracked() else { return };
        let Some(item) = c.items.get(index).cloned() else { return };
        pop.set(None);
        let len = item.insert.len();
        apply(edit::Edit { from: c.from, to: c.to, insert: item.insert, select: (len, len) });
        // A key leads on to its value, or to the keys of what it opens.
        if item.kind == Kind::Key {
            suggest(true, false);
        }
    };

    let goto = move |line: usize, column: usize| {
        let Some(el) = textarea.get_untracked() else { return };
        let text = el.value();
        let at = lex::byte_to_utf16(&text, lex::offset_of(&text, line, column)) as u32;
        let _ = el.focus();
        let _ = el.set_selection_range(at, at);
        pop.set(None);
        sync();
        reveal(true);
    };

    let on_input = move |_| {
        let Some(el) = textarea.get_untracked() else { return };
        on_change.run(el.value());
        sync();
        if quiet.get_value() || composing.get_value() {
            return;
        }
        suggest(false, false);
        reveal(false);
    };

    let on_keydown = move |ev: web_sys::KeyboardEvent| {
        if ev.is_composing() || ev.key_code() == 229 || disabled.get_untracked() {
            return;
        }
        let key = ev.key();
        let command = ev.ctrl_key() || ev.meta_key();
        let plain = !command && !ev.alt_key() && !ev.shift_key();
        if let Some(open) = pop.get_untracked() {
            let total = open.items.len();
            let handled = match key.as_str() {
                "ArrowDown" if plain && total > 0 => {
                    picked.set((picked.get_untracked() + 1) % total);
                    true
                }
                "ArrowUp" if plain && total > 0 => {
                    picked.set((picked.get_untracked() + total - 1) % total);
                    true
                }
                "PageDown" if plain && total > 0 => {
                    picked.set((picked.get_untracked() + VISIBLE_ROWS).min(total - 1));
                    true
                }
                "PageUp" if plain && total > 0 => {
                    picked.set(picked.get_untracked().saturating_sub(VISIBLE_ROWS));
                    true
                }
                "Enter" | "Tab" if plain && total > 0 => {
                    accept(picked.get_untracked());
                    true
                }
                // Escape closes the list, and only the list: the dialog around the editor stays open.
                "Escape" => {
                    ev.stop_propagation();
                    pop.set(None);
                    true
                }
                _ => false,
            };
            if handled {
                ev.prevent_default();
                return;
            }
            if total == 0 && !matches!(key.as_str(), "Shift" | "Control" | "Alt" | "Meta") {
                pop.set(None);
            }
        }
        if command && key == " " {
            ev.prevent_default();
            suggest(true, true);
        } else if command && key.eq_ignore_ascii_case("m") {
            ev.prevent_default();
            tab_moves.update(|v| *v = !*v);
        } else if command && key == "/" {
            ev.prevent_default();
            run(&edit::comment);
        } else if key == "Tab" && !command && !ev.alt_key() && !tab_moves.get_untracked() {
            ev.prevent_default();
            let outdent = ev.shift_key();
            run(&move |text: &str, start: usize, end: usize| edit::tab(text, start, end, outdent));
        } else if key == "Enter" && plain {
            ev.prevent_default();
            run(&edit::enter);
        } else {
            request_animation_frame(sync);
        }
    };

    let on_keyup = move |ev: web_sys::KeyboardEvent| {
        sync();
        if matches!(ev.key().as_str(), "ArrowLeft" | "ArrowRight" | "Home" | "End" | "PageUp" | "PageDown") {
            pop.set(None);
            reveal(false);
        } else if matches!(ev.key().as_str(), "ArrowUp" | "ArrowDown") && pop.with_untracked(Option::is_none) {
            reveal(false);
        }
    };

    let list_scroll = move |_| {
        if pop.with_untracked(Option::is_some) {
            place_list();
        }
    };

    // The text area never scrolls itself: it is as large as its text, and the container scrolls.
    let keep_still = move |_| {
        if let Some(el) = textarea.get_untracked() {
            el.set_scroll_top(0);
            el.set_scroll_left(0);
        }
    };

    // Keeps the selected suggestion in view as the arrows move through a long list.
    Effect::new(move |_| {
        let index = picked.get();
        request_animation_frame(move || {
            let Some(document) = web_sys::window().and_then(|w| w.document()) else { return };
            let Some(option) = document
                .get_element_by_id(&format!("ce{n}-o{index}"))
                .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
            else {
                return;
            };
            let Some(list) = option.parent_element() else { return };
            let (top, bottom) = (option.offset_top(), option.offset_top() + option.offset_height());
            if top < list.scroll_top() {
                list.set_scroll_top(top);
            } else if bottom > list.scroll_top() + list.client_height() {
                list.set_scroll_top(bottom - list.client_height());
            }
        });
    });

    let frame_style = format!("--ce-rows:{rows};--ce-lh:{LINE_PX}px;--ce-pad:{PAD_Y}px;--ce-padx:{PAD_X}px");
    let option_id = move |i: usize| format!("ce{n}-o{i}");
    let active = move || pop.with(|p| p.as_ref().filter(|c| !c.items.is_empty()).map(|_| option_id(picked.get())));

    view! {
        <div class="ce" class:disabled=move || disabled.get() node_ref=root style=frame_style>
            <div class="ce-frame">
                <div class="ce-scroll" node_ref=scroll on:scroll=list_scroll>
                    <div class="ce-inner">
                        <div
                            class="ce-gutter"
                            node_ref=gutter_ref
                            aria-hidden="true"
                            style=move || format!("--ce-digits:{}", digits.get())
                            inner_html=move || findings.with(|f| highlight::gutter(lines.get(), f, current.get()))
                        ></div>
                        <div class="ce-body">
                            <pre
                                class="ce-pre"
                                aria-hidden="true"
                                inner_html=move || value.with(|text| findings.with(|f| highlight::render(text, f, current.get())))
                            ></pre>
                            <textarea
                                class="ce-input"
                                node_ref=textarea
                                spellcheck="false"
                                autocomplete="off"
                                autocapitalize="off"
                                wrap="off"
                                placeholder=(!placeholder.is_empty()).then_some(placeholder)
                                disabled=move || disabled.get()
                                aria-labelledby=(!labelled_by.is_empty()).then_some(labelled_by)
                                aria-label=(labelled_by.is_empty() && !label.is_empty()).then_some(label)
                                aria-autocomplete=schema.map(|_| "list")
                                aria-controls=format!("ce{n}-list")
                                aria-activedescendant=active
                                prop:value=value.get_untracked()
                                on:input=on_input
                                on:keydown=on_keydown
                                on:keyup=on_keyup
                                on:click=move |_| {
                                    pop.set(None);
                                    sync();
                                }
                                on:focus=move |_| {
                                    focused.set(true);
                                    sync();
                                }
                                on:blur=move |_| {
                                    focused.set(false);
                                    pop.set(None);
                                }
                                on:scroll=keep_still
                                on:compositionstart=move |_| composing.set_value(true)
                                on:compositionend=move |_| {
                                    composing.set_value(false);
                                    suggest(false, false);
                                }
                            ></textarea>
                        </div>
                    </div>
                </div>
                <span class="ce-ruler" node_ref=ruler aria-hidden="true">{RULER}</span>
            </div>
            {move || {
                pop.get().map(|c| {
                    let typed = c.to - c.from;
                    let empty = c.items.is_empty();
                    let items = c.items.clone();
                    view! {
                        <div
                            class="ce-pop"
                            class:above=move || place.get().above
                            style=move || {
                                let p = place.get();
                                format!("left:{}px;top:{}px", p.left, p.top)
                            }
                            on:mousedown=|ev| ev.prevent_default()
                        >
                            {if empty {
                                view! { <div class="ce-pop-empty">"No suggestions here"</div> }.into_any()
                            } else {
                                view! {
                                    <ul class="ce-pop-list" role="listbox" id=format!("ce{n}-list") style=format!("max-height:{}px", ROW_PX * VISIBLE_ROWS as f64 + 8.0)>
                                        {items.into_iter().enumerate().map(|(i, item)| {
                                            let split = if item.label.is_char_boundary(typed) { typed.min(item.label.len()) } else { 0 };
                                            let (head, tail) = (item.label[..split].to_owned(), item.label[split..].to_owned());
                                            let on = move || picked.get() == i;
                                            view! {
                                                <li
                                                    id=option_id(i)
                                                    role="option"
                                                    class="ce-opt"
                                                    class:on=on
                                                    aria-selected=move || on().to_string()
                                                    on:mousedown=move |ev| {
                                                        ev.prevent_default();
                                                        accept(i);
                                                    }
                                                    on:mousemove=move |_| {
                                                        if picked.get_untracked() != i {
                                                            picked.set(i);
                                                        }
                                                    }
                                                >
                                                    <span class="ce-opt-kind" class:value={item.kind == Kind::Value} aria-hidden="true"></span>
                                                    <span class="ce-opt-label"><b>{head}</b>{tail}</span>
                                                    <span class="ce-opt-detail">{item.detail}</span>
                                                </li>
                                            }
                                        }).collect_view()}
                                    </ul>
                                }
                                .into_any()
                            }}
                            {move || {
                                pop.with(|p| p.as_ref().and_then(|c| c.items.get(picked.get())).map(|i| i.doc.clone()))
                                    .filter(|doc| !doc.is_empty())
                                    .map(|doc| view! { <div class="ce-pop-doc">{doc}</div> })
                            }}
                        </div>
                    }
                })
            }}
            <div class="ce-foot">
                <span class="ce-pos">{move || caret.with(|(line, col)| format!("Ln {line}, Col {col}"))}</span>
                <span
                    class="ce-sum"
                    class:bad=has_errors
                    class:warn=has_warnings
                    class:ok=is_clean
                    aria-live="polite"
                >
                    {move || {
                        let (errors, warnings) = (count(Level::Error), count(Level::Warning));
                        match (errors, warnings) {
                            (0, 0) if findings.with(Vec::is_empty) => "No problems".to_owned(),
                            (0, 0) => format!("{} to note", findings.with(Vec::len)),
                            (e, 0) => format!("{e} {}", if e == 1 { "error" } else { "errors" }),
                            (0, w) => format!("{w} {}", if w == 1 { "warning" } else { "warnings" }),
                            (e, w) => format!("{e} {}, {w} {}", if e == 1 { "error" } else { "errors" }, if w == 1 { "warning" } else { "warnings" }),
                        }
                    }}
                </span>
                {schema.map(|_| view! {
                    <button
                        type="button"
                        class="ce-link"
                        title="Ctrl+Space"
                        disabled=move || disabled.get()
                        on:mousedown=|ev| ev.prevent_default()
                        on:click=move |_| {
                            if let Some(el) = textarea.get_untracked() {
                                let _ = el.focus();
                            }
                            suggest(true, true);
                        }
                    >
                        "Suggest"
                    </button>
                })}
                <span class="ce-keys">"Ctrl+/ comments"</span>
                <button
                    type="button"
                    class="ce-link"
                    title="Ctrl+M switches between the two"
                    aria-pressed=move || tab_moves.get().to_string()
                    on:click=move |_| tab_moves.update(|v| *v = !*v)
                >
                    {move || if tab_moves.get() { "Tab moves focus" } else { "Tab indents" }}
                </button>
            </div>
            <ul class="ce-problems" aria-label="Problems">
                {move || {
                    findings
                        .get()
                        .into_iter()
                        .map(|f| {
                            let class = f.level.class();
                            let icon = if f.level == Level::Info { "info" } else { "alert" };
                            let (line, column) = (f.line, f.column);
                            view! {
                                <li class=class>
                                    <button
                                        type="button"
                                        class="ce-problem"
                                        disabled=line.is_none()
                                        on:click=move |_| {
                                            if let Some(line) = line {
                                                goto(line, column.unwrap_or(1));
                                            }
                                        }
                                    >
                                        <Icon name=icon size=14/>
                                        <span>
                                            {line.map(|l| view! { <code>{format!("line {l}")}</code> })}
                                            {f.message}
                                            {f.hint.map(|hint| view! { <small>{hint}</small> })}
                                        </span>
                                    </button>
                                </li>
                            }
                        })
                        .collect_view()
                }}
            </ul>
        </div>
    }
}

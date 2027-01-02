// Thin bridge between the Leptos UI and xterm.js (MIT, vendored next to this file).
(function () {
  const terms = new Map();
  let seq = 0;

  function palette() {
    const light = document.documentElement.getAttribute("data-theme") === "light";
    return light
      ? {
          background: "#fbfcfe", foreground: "#1b2333", cursor: "#3b5bdb", cursorAccent: "#fbfcfe",
          selectionBackground: "#b6c8ff88",
          black: "#1b2333", red: "#c92a2a", green: "#2b8a3e", yellow: "#b36b00", blue: "#1c64f2",
          magenta: "#9c36b5", cyan: "#0b7285", white: "#868e96",
          brightBlack: "#5c6577", brightRed: "#e03131", brightGreen: "#37b24d", brightYellow: "#e67700",
          brightBlue: "#3b82f6", brightMagenta: "#ae3ec9", brightCyan: "#1098ad", brightWhite: "#212529",
        }
      : {
          background: "#080b12", foreground: "#d7deea", cursor: "#22d3ee", cursorAccent: "#080b12",
          selectionBackground: "#4b6bff55",
          black: "#1a2030", red: "#ff6b7a", green: "#4ade80", yellow: "#fbbf24", blue: "#60a5fa",
          magenta: "#c084fc", cyan: "#22d3ee", white: "#cbd5e1",
          brightBlack: "#5b667c", brightRed: "#ff8a95", brightGreen: "#86efac", brightYellow: "#fcd34d",
          brightBlue: "#93c5fd", brightMagenta: "#d8b4fe", brightCyan: "#67e8f9", brightWhite: "#f8fafc",
        };
  }

  window.cdTerm = {
    available() {
      return typeof Terminal === "function" && typeof FitAddon === "object";
    },
    create(el, onData, onResize) {
      const term = new Terminal({
        fontFamily: "'Cascadia Code','Cascadia Mono','JetBrains Mono',Consolas,monospace",
        fontSize: 13,
        lineHeight: 1.18,
        cursorBlink: true,
        scrollback: 5000,
        allowProposedApi: true,
        screenReaderMode: true,
        theme: palette(),
      });
      const fit = new FitAddon.FitAddon();
      term.loadAddon(fit);
      term.attachCustomKeyEventHandler(event => {
        if ((event.ctrlKey || event.metaKey) && (event.key.toLowerCase() === "k" || (event.shiftKey && event.key.toLowerCase() === "p"))) return false;
        if (event.shiftKey && event.key === "Escape") {
          if (event.type === "keydown") {
            event.preventDefault();
            event.stopPropagation();
            el.closest(".drawer, .modal, .page")?.querySelector("button:not(:disabled)")?.focus();
          }
          return false;
        }
        return true;
      });
      term.open(el);
      const id = ++seq;
      let timer = 0;
      const refit = () => {
        clearTimeout(timer);
        timer = setTimeout(() => {
          try { if (el.clientWidth > 20 && el.clientHeight > 20) fit.fit(); } catch (e) { /* hidden */ }
        }, 30);
      };
      const ro = new ResizeObserver(refit);
      ro.observe(el);
      const data = term.onData((d) => onData(d));
      const resize = term.onResize((s) => onResize(s.cols, s.rows));
      const themeObserver = new MutationObserver(() => { term.options.theme = palette(); });
      themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
      try { fit.fit(); } catch (e) { /* not laid out yet */ }
      terms.set(id, { term, dispose() {
        ro.disconnect();
        clearTimeout(timer);
        themeObserver.disconnect();
        data.dispose();
        resize.dispose();
        // open() queues xterm's first viewport measurement. An immediate exec
        // failure must not destroy the renderer before that timer runs.
        setTimeout(() => term.dispose(), 0);
      } });
      return id;
    },
    size(id) {
      const t = terms.get(id);
      return t ? [t.term.cols, t.term.rows] : [80, 24];
    },
    write(id, b64) {
      const t = terms.get(id);
      if (!t) return;
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      t.term.write(bytes);
    },
    writeText(id, text) {
      const t = terms.get(id);
      if (t) t.term.write(text);
    },
    focus(id) {
      const t = terms.get(id);
      if (t) t.term.focus();
    },
    clear(id) {
      const t = terms.get(id);
      if (t) t.term.clear();
    },
    dispose(id) {
      const t = terms.get(id);
      if (!t) return;
      terms.delete(id);
      t.dispose();
    },
  };
})();

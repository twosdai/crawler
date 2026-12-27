"use strict";
(() => {
  const limit = 4000;
  const code = document.getElementById("code");
  const bar = document.getElementById("selection-bar");
  if (!code || !bar) return;
  const byId = (id) => document.getElementById(id);
  const lines = Array.from(code.querySelectorAll(".line"));
  const size = (text) => new TextEncoder().encode(text).length;
  const menu = byId("selection-menu");
  const actions = byId("selection-actions");
  const toggle = byId("selection-toggle");
  const question = bar.closest("form").elements.question;
  let anchor = 0;

  function openActions(open) {
    actions.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
  }

  function place(rect) {
    openActions(false);
    menu.hidden = false;
    const left = Math.min(rect.right, document.documentElement.clientWidth - 240);
    menu.style.left = window.scrollX + Math.max(0, left) + "px";
    menu.style.top = window.scrollY + rect.bottom + 4 + "px";
  }

  function show(first, last, text) {
    let snippet = text;
    while (size(snippet) > limit) snippet = snippet.slice(0, Math.floor(snippet.length * 0.9));
    const range = first === last ? String(first) : first + "-" + last;
    byId("selected-code").value = snippet;
    byId("selected-lines").value = range;
    byId("selection-label").textContent = "lines " + range + (snippet === text ? "" : " (truncated)");
    byId("selection-preview").textContent = snippet;
    bar.hidden = false;
  }

  function fromSelection(event) {
    if (menu.contains(event.target) || event.key === "Escape") return;
    const selected = window.getSelection();
    if (!selected.rangeCount || selected.isCollapsed) return;
    const range = selected.getRangeAt(0);
    if (!code.contains(range.commonAncestorContainer)) return;
    const hit = lines.filter((line) => {
      if (!range.intersectsNode(line)) return false;
      const part = document.createRange();
      part.selectNodeContents(line);
      if (line.contains(range.startContainer)) part.setStart(range.startContainer, range.startOffset);
      if (line.contains(range.endContainer)) part.setEnd(range.endContainer, range.endOffset);
      return part.toString() !== "";
    });
    const text = selected.toString();
    if (!hit.length || !text.trim()) return;
    show(Number(hit[0].dataset.line), Number(hit[hit.length - 1].dataset.line), text);
    const rects = range.getClientRects();
    place(rects[rects.length - 1]);
  }

  document.addEventListener("mouseup", fromSelection);
  document.addEventListener("keyup", fromSelection);

  // A click in the line-number gutter selects the line; shift-click extends it.
  code.addEventListener("mousedown", (event) => {
    const line = event.target;
    if (event.button !== 0 || !line.classList.contains("line")) return;
    const gutter = parseFloat(getComputedStyle(line, "::before").width) || 0;
    if (event.clientX - line.getClientRects()[0].left > gutter * 1.25) return;
    // Keeps the browser's own shift-click text selection from replacing this one.
    event.preventDefault();
    window.getSelection().removeAllRanges();
    const clicked = Number(line.dataset.line);
    if (!event.shiftKey || !anchor) anchor = clicked;
    const first = Math.min(anchor, clicked);
    const last = Math.max(anchor, clicked);
    show(first, last, lines.slice(first - 1, last).map((l) => l.textContent).join(""));
    const rect = line.getClientRects()[0];
    place({ right: rect.left + gutter * 1.25, bottom: rect.bottom });
  });

  function clear() {
    byId("selected-code").value = "";
    byId("selected-lines").value = "";
    bar.hidden = true;
    menu.hidden = true;
    anchor = 0;
    window.getSelection().removeAllRanges();
  }

  function focusQuestion() {
    menu.hidden = true;
    byId("ai-session").open = true;
    question.focus();
  }

  // Keeps the highlight while the menu is being used.
  menu.addEventListener("mousedown", (event) => event.preventDefault());
  toggle.addEventListener("click", () => openActions(actions.hidden));
  byId("selection-explain").addEventListener("click", () => {
    focusQuestion();
    question.value = "Explain how this works.";
    question.form.requestSubmit();
  });
  byId("selection-custom").addEventListener("click", focusQuestion);
  byId("selection-dismiss").addEventListener("click", clear);
  byId("selection-clear").addEventListener("click", clear);
  document.addEventListener("mousedown", (event) => {
    if (!menu.contains(event.target) && !code.contains(event.target)) menu.hidden = true;
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") menu.hidden = true;
  });
})();

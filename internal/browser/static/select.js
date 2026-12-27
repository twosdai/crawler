"use strict";
(() => {
  const limit = 4000;
  const code = document.getElementById("code");
  const bar = document.getElementById("selection-bar");
  if (!code || !bar) return;
  const byId = (id) => document.getElementById(id);
  const lines = Array.from(code.querySelectorAll(".line"));
  const size = (text) => new TextEncoder().encode(text).length;
  let anchor = 0;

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

  function fromSelection() {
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
    if (hit.length && text.trim()) show(Number(hit[0].dataset.line), Number(hit[hit.length - 1].dataset.line), text);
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
  });

  byId("selection-ask").addEventListener("click", () => bar.closest("form").elements.question.focus());
  byId("selection-clear").addEventListener("click", () => {
    byId("selected-code").value = "";
    byId("selected-lines").value = "";
    bar.hidden = true;
    anchor = 0;
    window.getSelection().removeAllRanges();
  });
})();

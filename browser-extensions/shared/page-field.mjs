/** Runs only in the browser's isolated world, on explicit activeTab gestures. */
export function pageField(action, token = "", replacement = "") {
  const stateName = "__azremExplicitFieldV1";
  const fail = code => ({ ok: false, code });
  if (!/^https?:$/.test(location.protocol) || window !== window.top) return fail("unsupported_field");

  const isTextControl = (node, win) =>
    (node instanceof win.HTMLTextAreaElement && !node.disabled && !node.readOnly) ||
    (node instanceof win.HTMLInputElement && ["text", "search"].includes(node.type) && !node.disabled && !node.readOnly);

  const isEditableHost = (node, doc, win) => {
    if (!(node instanceof win.HTMLElement)) return false;
    if (!node.isContentEditable && doc.designMode !== "on") return false;
    if (node.querySelector("script, iframe, object, embed, input[type='password']")) return false;
    return true;
  };

  const eligible = (node, doc, win) => Boolean(node) && (isTextControl(node, win) || isEditableHost(node, doc, win));

  const value = (node, win) => {
    if (node instanceof win.HTMLInputElement || node instanceof win.HTMLTextAreaElement) return node.value;
    return (node.innerText ?? node.textContent ?? "").replace(/\r\n?/g, "\n");
  };

  const resolveActive = () => {
    let doc = document;
    let win = window;
    const frames = [];
    for (let depth = 0; depth < 4; depth++) {
      let node = doc.activeElement;
      while (node && node.shadowRoot && node.shadowRoot.activeElement) {
        node = node.shadowRoot.activeElement;
      }
      if (node && node instanceof win.HTMLIFrameElement) {
        try {
          const childDoc = node.contentDocument;
          const childWin = node.contentWindow;
          if (!childDoc || !childWin) return null;
          frames.push({ frame: node, doc: childDoc });
          doc = childDoc;
          win = childWin;
          continue;
        } catch {
          return null;
        }
      }
      return { node, doc, win, frames };
    }
    return null;
  };

  const insertPlainText = (doc, node, text, range) => {
    const fragment = doc.createDocumentFragment();
    const lines = text.split("\n");
    lines.forEach((line, index) => {
      if (index > 0) fragment.appendChild(doc.createElement("br"));
      if (line.length > 0 || lines.length === 1) fragment.appendChild(doc.createTextNode(line));
    });
    if (range) {
      range.deleteContents();
      range.insertNode(fragment);
      range.collapse(false);
    } else {
      node.replaceChildren(fragment);
    }
  };

  if (action === "release") {
    delete globalThis[stateName];
    return { ok: true };
  }

  if (action === "capture") {
    delete globalThis[stateName];
    const resolved = resolveActive();
    if (!resolved) return fail("unsupported_field");
    const { node, doc, win, frames } = resolved;
    if (
      !eligible(node, doc, win) ||
      /password|one-time-code/i.test(node.autocomplete ?? "") ||
      !node.getClientRects().length ||
      win.getComputedStyle(node).visibility !== "visible"
    ) {
      return fail("unsupported_field");
    }
    const original = value(node, win);
    let start = 0;
    let end = original.length;
    let capturedRange = null;
    if (isTextControl(node, win)) {
      if (typeof node.selectionStart === "number" && node.selectionEnd > node.selectionStart) {
        start = node.selectionStart;
        end = node.selectionEnd;
      }
    } else {
      const selection = win.getSelection();
      if (selection?.rangeCount && !selection.isCollapsed) {
        const range = selection.getRangeAt(0);
        if (!node.contains(range.commonAncestorContainer)) return fail("unsupported_field");
        capturedRange = range.cloneRange();
      }
    }
    const text = capturedRange
      ? capturedRange.toString().replace(/\r\n?/g, "\n")
      : original.slice(start, end);
    if (!text || new TextEncoder().encode(text).length > 24 * 1024) return fail("text_limit");
    const id = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, "0")).join("");
    globalThis[stateName] = { id, node, doc, win, frames, original, start, end, capturedRange, url: location.href };
    return { ok: true, token: id, text, origin: location.origin };
  }

  const state = globalThis[stateName];
  const framesIntact =
    state &&
    state.frames.every(({ frame, doc }) => {
      try {
        return frame.isConnected && frame.contentDocument === doc;
      } catch {
        return false;
      }
    });
  if (
    action !== "apply" ||
    !state ||
    !framesIntact ||
    token !== state.id ||
    !state.node.isConnected ||
    !eligible(state.node, state.doc, state.win) ||
    location.href !== state.url ||
    value(state.node, state.win) !== state.original ||
    typeof replacement !== "string" ||
    new TextEncoder().encode(replacement).length > 262144
  ) {
    return fail("field_changed");
  }

  const { node, doc, win, original, start, end, capturedRange } = state;
  // Never bypass a site's beforeinput veto; it may also change the field.
  if (
    !node.dispatchEvent(new win.InputEvent("beforeinput", { inputType: "insertReplacementText", data: replacement, bubbles: true, cancelable: true })) ||
    value(node, win) !== original ||
    !node.isConnected ||
    !eligible(node, doc, win)
  ) {
    return fail("field_changed");
  }

  if (isTextControl(node, win)) {
    const next = original.slice(0, start) + replacement + original.slice(end);
    const proto = node instanceof win.HTMLInputElement ? win.HTMLInputElement.prototype : win.HTMLTextAreaElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(node, next);
    node.setSelectionRange(start, start + replacement.length);
  } else {
    insertPlainText(doc, node, replacement, capturedRange);
  }

  delete globalThis[stateName];
  node.dispatchEvent(new win.InputEvent("input", { inputType: "insertReplacementText", data: replacement, bubbles: true }));
  return { ok: true };
}

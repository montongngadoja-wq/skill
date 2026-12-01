# Driving a Forge app UI over CDP

UI Kit 2 apps mount in the parent document, so their inputs are ordinary `input`/`textarea` elements in the top frame — but they are React-controlled, and coordinate clicks only land inside the visible viewport. Both facts cause silent failures that look like "the app ignored me".

## 1. Setting a value React actually sees

`Input.insertText`, `Input.dispatchKeyEvent`, and `document.execCommand('insertText')` can all leave the field at `value.length == 0` because React tracks the DOM value in `_valueTracker` and ignores a change it did not originate. Clear the tracker, use the prototype setter, then dispatch a real `input` event:

```js
(idx, val) => {
  const t = document.querySelectorAll('textarea')[idx];
  if (!t) return 'nofield';
  t.focus();
  if (t._valueTracker) t._valueTracker.setValue('');            // reset React's snapshot
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, val);
  t.dispatchEvent(new InputEvent('input', {bubbles: true, inputType: 'insertText', data: val}));
  t.dispatchEvent(new Event('change', {bubbles: true}));
  return 'ok';
}
```

Same shape for `<input>` with `HTMLInputElement.prototype`. Target by stable id suffix (`input[id$="spotlight-projects"]`) — the app-instance prefix in front of the id changes per install.

After setting, **re-query before verifying**: the component re-renders and replaces the node, so the object you set reads `len=0` while the live DOM holds the text. A fresh `JSON.stringify([...document.querySelectorAll('textarea')].map(t=>t.value))` is the check that counts.

## 2. Click only what is in the viewport

`Input.dispatchMouseEvent` at `y` greater than `window.innerHeight` is accepted and does nothing — no error, no effect. A panel whose primary button sits below the fold looks like a broken app.

```js
(re) => {
  const b = [...document.querySelectorAll('button')].filter(x => new RegExp(re, 'i').test((x.innerText||'').trim()));
  if (!b.length) return 'nf';
  const t = b[b.length - 1];
  t.scrollIntoView({block: 'center'});
  const r = t.getBoundingClientRect();
  return JSON.stringify([Math.round(r.x + r.width/2), Math.round(r.y + r.height/2), t.disabled, Math.round(window.innerHeight)]);
}
```

Scroll first, **then** read the rect, then click. Return `innerHeight` alongside the coordinates so an out-of-viewport click is visible in the log instead of silent. Same treatment for custom dropdowns: locate the trigger, scroll it into view, click, then re-query the open menu (`[role=menuitem]`, or a leaf-text scan for the option label) for its own rect — the menu is a portal and its coordinates are unrelated to the trigger's.

## 3. Multi-step wizards: one scripted stage at a time

A generator UI (prompt → "Draft with AI" → generated spec → "Save") only reveals the next control after the previous stage settles. Do not assume the submit button exists up front: dump the button set after each stage (`innerText`, rect, `disabled`) and drive the stage that is present. If the save appears to succeed but the object is absent from the list, the click missed — check `innerHeight`, not the backend.

## 4. Recovering a dead tab

When `/json/list` returns `[]` for a port, the profile is alive but has no page; do not relaunch the browser (that loses the prepared session). Open one over HTTP:

```python
urllib.request.urlopen(urllib.request.Request(
    'http://127.0.0.1:%d/json/new?%s' % (port, quote(url, safe=':/?=&')), method='PUT'), timeout=15)
```

`PUT` on modern Edge/Chrome; `GET` is rejected.

## 5. Reading the result of an action

Read the rendered surface, not a toast: `(document.querySelector('#jira-page-layout-main') || document.querySelector('main')).innerText`. Section headers in that text ("My spotlights", "Team spotlights", "N") tell you whether an object exists and with which visibility scope — that is the evidence you need for a cross-user claim, so capture it verbatim in the notes.

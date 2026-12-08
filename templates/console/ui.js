// The page's own furniture, shared by the full console and the hosted page: browser storage, copy
// buttons and short labels. Nothing here holds or reads a key, and nothing here writes to storage.
// The page is always chalk paper: the full console's boot clears THEME_KEY, an older stored
// preference, so browsers that kept one open on chalk paper too.
var THEME_KEY = 'nostr-relay-deploy/theme';
function storage() {
  try { return window.localStorage; } catch (err) { log('Browser storage is unavailable. ' + err.message, 'bad'); return null; }
}
function copier(id) {
  return function (ev) {
    var button = ev.currentTarget;
    navigator.clipboard.writeText($(id).textContent).then(function () { button.textContent = 'Copied'; },
      function () { button.textContent = 'Select & copy'; });
  };
}
// The label stays until the button loses focus, rather than for a guessed delay.
function copyButton(button, id) {
  button.addEventListener('click', copier(id));
  button.addEventListener('blur', function () { button.textContent = 'Copy'; });
}
function shortSession(id) { return id.length > 12 ? id.slice(0, 10) + '…' : id; }
function viewerCopy(label, text) {
  var b = el('button', label);
  b.type = 'button';
  b.addEventListener('click', function () {
    navigator.clipboard.writeText(text).then(function () { b.textContent = 'Copied'; }, function () { b.textContent = 'Select & copy'; });
  });
  b.addEventListener('blur', function () { b.textContent = label; });
  return b;
}

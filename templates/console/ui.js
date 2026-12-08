// The page's own furniture, shared by the full console and the hosted page: the color theme (the
// one thing this file keeps in browser storage), copy buttons and short labels. Nothing here holds
// or reads a key.
var THEME_KEY = 'nostr-relay-deploy/theme';
function storage() {
  try { return window.localStorage; } catch (err) { log('Browser storage is unavailable. ' + err.message, 'bad'); return null; }
}
function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}
function toggleTheme() {
  var set = document.documentElement.dataset.theme;
  var dark = set ? set === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches;
  var next = dark ? 'light' : 'dark';
  applyTheme(next);
  var store = storage();
  if (store) store.setItem(THEME_KEY, next);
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

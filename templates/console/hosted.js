// Boot of the hosted page: hydrate.py joins core.js, ui.js, workspace.js and this file, and nothing
// else, for a relay that lives under a path of a company origin (BASE), whose root and whose one
// browser session are that company's Console. The page shows the signed-in account's rooms and
// signs in to the gateway with the Console's principal, held in memory (workspace.js
// gatewayFetch). It has no Relay tab, no Org viewer and no key of its own: nothing a browser key,
// a secret key or a room key is typed into, read from or kept in. Browser storage holds the color
// theme alone.
var kept = storage();
applyTheme(kept && kept.getItem(THEME_KEY));
$('theme').addEventListener('click', action(toggleTheme));
$('relay').hidden = false;
$('relay-url').textContent = RELAY_URL;
accountWire();
// An invite link (<origin><BASE>/join/#nm1_…, or the console's #join=nm1_…) opens this page with
// its token in the fragment, which the browser sent nowhere. Once the account is in view it goes
// into the join field, and out of the address bar and the history entry, since it is a bearer
// secret; while nobody is signed in it stays in the address, for after the Console's sign-in.
function joinToken() {
  var given;
  try { given = decodeURIComponent(location.hash.slice(1)); } catch (err) { return null; }
  return /^nm1_[A-Za-z0-9_-]+$/.test(given) ? given : (/(?:^|&)join=(nm1_[A-Za-z0-9_-]+)/.exec(given) || [])[1] || null;
}
accountProbe().then(function () {
  var token = joinToken();
  if (!token || !account.me || account.me.authenticated !== true) return;
  $('account-join-token').value = token;
  history.replaceState(null, '', location.pathname + location.search);
});

// Boot of the hosted page: hydrate.py joins core.js, ui.js, workspace.js and this file, and nothing
// else, for a relay that lives under a path of a company origin (BASE), whose root and whose one
// browser session are that company's Console. The page shows the signed-in account's rooms and
// signs in to the gateway with the Console's principal, held in memory (workspace.js
// gatewayFetch). It has no Relay tab, no Org viewer and no key of its own: nothing a browser key,
// a secret key or a room key is typed into, read from or kept in. It keeps nothing in browser
// storage, and like the full console it is always chalk paper. Its header is Crosswire's (hydrate.py
// HOSTED_TITLE, unless [console] names a title): the mark leads to this page's own root (<BASE>/,
// whether it was opened at <BASE> or <BASE>/), and a crumb before it back to the origin's root, the
// workspace. Signed out, refused or unavailable, the card says which (workspace.js hostedGate).
$('relay').hidden = false;
$('relay-url').textContent = RELAY_URL;
// The footer names the page as its header does; the full console names its relay there, from NIP-11.
$('relay-name').textContent = document.title || 'Crosswire';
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

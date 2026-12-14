// The relay console: the shared state and the small helpers every other part uses.
// hydrate.py joins core.js, ui.js, nm1.js, secp256k1.js, org-engine.js, member.js, workspace.js,
// viewer.js and boot.js, in that order, inside one strict-mode function. The hosted page of a
// company origin joins core.js, ui.js, workspace.js and hosted.js only: nothing that holds a raw
// key or a room key (hydrate.py HOSTED_CONSOLE_SCRIPTS).
//
// The page's own settings, written by hydrate.py on <main id="page">: data-base, the path the
// relay and its gateway live under on this origin ("" at the root); data-relay, the relay's
// NIP-42 URL ("" for wss:// on this host); data-principal, where the hosted page asks the
// origin's Console for the principal it signs in to the gateway with ("" on the full console).
var PAGE = document.getElementById('page');
var BASE = (PAGE && PAGE.dataset.base) || '';
var PRINCIPAL_URL = (PAGE && PAGE.dataset.principal) || '';
var HOSTED = PRINCIPAL_URL !== '';
var RELAY_URL = canonicalRelay((PAGE && PAGE.dataset.relay) || 'wss://' + location.host) || 'wss://' + location.host;
var HOST_RELAY_URL = RELAY_URL;
var KIND_NAMES = { 1059: 'gift wrap', 4410: 'envelope', 4411: 'receipt' };
var state = { ws: null, me: null, member: false, relayKey: null, signer: null, busy: false, membershipSub: null,
              pending: new Map(), subs: new Map(), seq: 0, group: null, link: null,
              counts: { groups: null, mail: null } };

function isExternalRelay() { return RELAY_URL !== HOST_RELAY_URL; }
function allowedBrowserRelay(text) {
  var url = canonicalRelay(String(text || '').trim());
  if (!url) return null;
  var u = new URL(url);
  if (u.protocol === 'wss:') return url;
  if (u.protocol === 'ws:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]')) return url;
  return null;
}

function $(id) { return document.getElementById(id); }
function now() { return Math.floor(Date.now() / 1000); }
function short(hex) { return hex.slice(0, 10) + '…' + hex.slice(-6); }
function when(ts) { return new Date(ts * 1000).toLocaleString(); }
function tagValue(e, name) { var t = e.tags.find(function (x) { return x[0] === name && x.length > 1; }); return t ? t[1] : null; }
function tagValues(e, name) { return e.tags.filter(function (x) { return x[0] === name && x.length > 1; }).map(function (x) { return x[1]; }); }
function el(tag, text, cls) { var n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
function cell(row, content) { var td = el('td'); if (typeof content === 'string') td.textContent = content; else td.appendChild(content); row.appendChild(td); return td; }
function log(text, cls) { var li = el('li', new Date().toLocaleTimeString() + '  ' + text, cls); $('log').prepend(li); }
function action(fn) {
  return function (ev) {
    if (ev) ev.preventDefault();
    return Promise.resolve().then(fn).catch(function (err) { log(err && err.message ? err.message : String(err), 'bad'); });
  };
}
// A relay URL in its one canonical form, nostr-mailbox's canonical_relay_url: ws:// or wss://, the
// host lowercased, no default port, no credentials, query or fragment, and a path of unreserved
// segments with no trailing slash (wss://h/wire/ is wss://h/wire). null for anything else. Every
// comparison of relay URLs in this page goes through it: the relay compares NIP-42 proofs with its
// own URL literally, so a URL is signed and compared only in this form.
function canonicalRelay(text) {
  var u;
  try { u = new URL(String(text)); } catch (err) { return null; }
  if ((u.protocol !== 'wss:' && u.protocol !== 'ws:') || !u.hostname || u.username || u.password || u.search || u.hash) return null;
  var path = u.pathname === '/' ? '' : u.pathname.replace(/\/$/, '');
  if (path && (!/^(\/[A-Za-z0-9._~-]+)+$/.test(path) || /(^|\/)\.\.?(\/|$)/.test(path))) return null;
  return u.protocol + '//' + u.host + path;          // URL lowercases the host and drops a default port
}

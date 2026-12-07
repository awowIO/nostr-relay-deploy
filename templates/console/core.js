// The relay console: the shared state and the small helpers every other part uses.
// hydrate.py joins core.js, nm1.js, secp256k1.js, org-engine.js, member.js, workspace.js,
// viewer.js and boot.js, in that order, inside one strict-mode function.
var RELAY_URL = 'wss://' + location.host;
var KIND_NAMES = { 1059: 'gift wrap', 4410: 'envelope', 4411: 'receipt' };
var state = { ws: null, me: null, member: false, relayKey: null, signer: null, busy: false, membershipSub: null,
              pending: new Map(), subs: new Map(), seq: 0, group: null, link: null,
              counts: { groups: null, mail: null } };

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

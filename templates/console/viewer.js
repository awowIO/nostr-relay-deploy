// ------------------------------------------------------------------ Org viewer
// The Org viewer dials the relay its visitor names (this one unless they say otherwise),
// signs in with a key that stays in this tab, opens the topic keyrings addressed to that
// key and shows every topic it unlocks, decrypted here, as messages arrive. It keeps a
// socket of its own: the Relay tab can lend it its signer, and nothing else.
var VIEWER_RELAY_KEY = 'nostr-relay-deploy/viewer-relay';
var VIEWER_TAB_KEY = 'nostr-relay-deploy/viewer-session';
// How long a relay has to answer one request: nostr-mailbox's event.DEFAULT_WAIT_S.
var VIEWER_WAIT_S = 25;
// How many stored events a live subscription replays before it streams: nostr-mailbox's
// relay.LIVE_LIMIT. The viewer has read them already and drops them by id.
var VIEWER_LIVE_LIMIT = 1;
// Relative times ("3 min ago") count whole minutes, so they are redrawn once a minute.
var VIEWER_TICK_MS = 60 * 1000;
var viewer = freshViewer([]);
var viewerTicking = false;
function freshViewer(imported) {
  return { ws: null, url: null, me: null, signer: null, borrowed: false, busy: false, gen: 0, seq: 0,
           pending: new Map(), subs: new Map(), live: new Map(), link: 'idle', wraps: new Set(), seen: new Set(),
           records: [], rejected: [], rings: new Map(), topics: new Map(), imported: imported, journal: null,
           nodes: new Map(), bodies: new Map(), expanded: new Set(), target: null, drawing: false,
           filter: { topic: null, sender: null, harness: null, urgency: null, kind: null, text: '', hideJoins: true, newestFirst: true } };
}
function tabStorage() {
  try { return window.sessionStorage || null; }
  catch (err) { log('Tab storage is unavailable: ' + err.message, 'bad'); return null; }
}
function viewerSay(text, cls) { var p = $('viewer-signin-status'); p.textContent = text; p.className = 'note' + (cls ? ' ' + cls : ''); }
// A failed step says why beside what the visitor is looking at, and in the activity log.
function viewerAction(fn) {
  return function (ev) {
    if (ev && ev.preventDefault) ev.preventDefault();
    return Promise.resolve().then(fn).catch(function (err) {
      var message = err && err.message ? err.message : String(err);
      log('Org viewer: ' + message, 'bad');
      if (viewer.me) viewerLink(viewer.ws ? viewer.link : 'closed', message);
      else viewerSay(message, 'bad');
    });
  };
}
function shortNpub(hex) { var n = npubOf(hex); return n.slice(0, 12) + '…' + n.slice(-4); }
function shortSession(id) { return id.length > 12 ? id.slice(0, 10) + '…' : id; }

// --------------------------------------------------------------- its own socket
function viewerSend(message) {
  var ws = viewer.ws;
  if (!ws || ws.readyState !== WebSocket.OPEN) throw new Error('The connection to ' + viewer.url + ' is closed. Refresh to reconnect.');
  ws.send(JSON.stringify(message));
}
function viewerWait(map, id, what, write) {
  return new Promise(function (resolve, reject) {
    var timer = setTimeout(function () {
      map.delete(id);
      reject(new Error(viewer.url + ' did not answer ' + what + ' within ' + VIEWER_WAIT_S + ' seconds.'));
    }, VIEWER_WAIT_S * 1000);
    map.set(id, { events: [], resolve: function (v) { clearTimeout(timer); resolve(v); },
                  reject: function (err) { clearTimeout(timer); reject(err); } });
    try { if (write) write(); } catch (err) { map.get(id).reject(err); map.delete(id); }
  });
}
function viewerFrame(ws, frame) {
  if (ws !== viewer.ws || !Array.isArray(frame)) return;
  var verb = frame[0], id = frame[1];
  if (verb === 'AUTH' && typeof id === 'string') {
    var waiting = viewer.pending.get('challenge');
    if (waiting) { viewer.pending.delete('challenge'); waiting.resolve(id); }
  } else if (verb === 'OK') {
    var done = viewer.pending.get(id);
    if (done) { viewer.pending.delete(id); done.resolve({ ok: frame[2] === true, message: frame[3] || '' }); }
  } else if (verb === 'EVENT' || verb === 'EOSE' || verb === 'CLOSED') {
    var live = viewer.live.get(id);
    if (live) {
      if (verb === 'EVENT') live(frame[2]);
      else if (verb === 'CLOSED') {
        viewer.live.delete(id);
        viewerLink('closed', 'The relay ended a live subscription: ' + (frame[2] || 'no reason given') + '. Refresh to reopen it.');
      }
      return;
    }
    var sub = viewer.subs.get(id);
    if (!sub) return;
    if (verb === 'EVENT') { sub.events.push(frame[2]); return; }
    viewer.subs.delete(id);
    if (verb === 'CLOSED') { sub.reject(new Error('The relay refused a request: ' + (frame[2] || 'no reason given') + '.')); return; }
    try { viewerSend(['CLOSE', id]); } catch (err) { sub.reject(err); return; }
    sub.resolve(sub.events);
  } else if (verb === 'NOTICE') log('Org viewer · ' + viewer.url + ' says: ' + frame[1], 'bad');
}
function viewerDropped(ws, reason) {
  if (ws !== viewer.ws) return;
  viewer.ws = null;
  [viewer.pending, viewer.subs].forEach(function (map) {
    map.forEach(function (request) { request.reject(new Error(reason)); });
    map.clear();
  });
  viewer.live.clear();
  viewerLink('closed', reason + ' Refresh to reconnect.');
}
function viewerDial(url) {
  var ws = new WebSocket(url);
  viewer.ws = ws;
  ws.onmessage = function (m) {
    var frame;
    try { frame = JSON.parse(m.data); }
    catch (err) { log('Org viewer: ' + url + ' sent a frame that is not JSON (' + err.message + ').', 'bad'); return; }
    viewerFrame(ws, frame);
  };
  ws.onerror = function () { viewerDropped(ws, 'Cannot reach ' + url + '.'); };
  ws.onclose = function () { viewerDropped(ws, 'The connection to ' + url + ' closed.'); };
  return viewerWait(viewer.pending, 'challenge', 'a NIP-42 sign-in challenge');
}
async function viewerAuthenticate(challenge) {
  var proof = await viewer.signer.signEvent({ kind: 22242, created_at: now(), tags: [['relay', viewer.url], ['challenge', challenge]], content: '' });
  if (proof.pubkey !== viewer.me) throw new Error('The signer answered with another key. Sign out and sign in again.');
  var answer = await viewerWait(viewer.pending, proof.id, 'the sign-in', function () { viewerSend(['AUTH', proof]); });
  if (!answer.ok) throw new Error('The relay refused the sign-in: ' + (answer.message || 'no reason given') + '.');
}
function viewerQuery(filter) {
  var id = 'v' + (++viewer.seq);
  return viewerWait(viewer.subs, id, 'a request', function () { viewerSend(['REQ', id, filter]); });
}
// Every stored event the filter matches, walked back with until as nostr-mailbox's
// relay.query_all walks it. The REQ names no limit: the relay's own ceiling sizes a page.
async function viewerQueryAll(filter) {
  var seen = new Map(), until = null;
  for (;;) {
    var page = await viewerQuery(until === null ? filter : Object.assign({}, filter, { until: until }));
    if (!page.length) return Array.from(seen.values());
    var low = Infinity, fresh = 0;
    page.forEach(function (e) {
      low = Math.min(low, e.created_at);
      if (!seen.has(e.id)) { seen.set(e.id, e); fresh += 1; }
    });
    until = fresh ? low : low - 1;
    if (!(until >= 0)) return Array.from(seen.values());
  }
}
function viewerSubscribe(filter, onEvent) {
  var id = 'v' + (++viewer.seq);
  viewer.live.set(id, onEvent);
  viewerSend(['REQ', id, Object.assign({}, filter, { limit: VIEWER_LIVE_LIMIT })]);
}
function viewerUnsubscribe() {
  var open = viewer.ws && viewer.ws.readyState === WebSocket.OPEN;
  if (open) viewer.live.forEach(function (_, id) { viewerSend(['CLOSE', id]); });
  viewer.live.clear();
}
function viewerClose(reason) {
  var ws = viewer.ws;
  viewer.gen += 1;                    // a read still in flight is dropped
  viewer.ws = null;
  [viewer.pending, viewer.subs].forEach(function (map) {
    map.forEach(function (request) { request.reject(new Error(reason)); });
    map.clear();
  });
  viewer.live.clear();
  if (ws) ws.close();
}

// ---------------------------------------------------------------- signing in
async function viewerSignIn(method) {
  if (viewer.busy) return;
  var url = ORG.relayAddress($('viewer-relay').value), signer, borrowed = false, secret = null;
  if (method === 'key') {
    secret = $('viewer-nsec').value.trim();
    $('viewer-nsec').value = '';
    if (!secret) throw new Error('Paste the nsec1… secret key of a member key or a viewer key.');
    signer = browserSigner(secret);
  } else if (method === 'extension') {
    if (!window.nostr) throw new Error('No browser key extension (such as Alby or nos2x) answered on this page. Paste a key instead.');
    signer = extensionSigner(window.nostr);
  } else {
    if (!state.member || !state.signer) throw new Error('Sign in on the Relay tab first, or use a key here.');
    if (url !== RELAY_URL) throw new Error('The Relay tab’s session signs in to ' + RELAY_URL + ' only.');
    signer = state.signer;
    borrowed = true;
  }
  await viewerOpen(url, signer, borrowed);
  if (kept) kept.setItem(VIEWER_RELAY_KEY, url);
  var tab = tabStorage();
  if (tab && $('viewer-keep').checked && !borrowed) {
    tab.setItem(VIEWER_TAB_KEY, JSON.stringify(secret ? { relay: url, nsec: secret } : { relay: url, extension: true }));
  } else if (tab) tab.removeItem(VIEWER_TAB_KEY);
}
async function viewerOpen(url, signer, borrowed) {
  var imported = viewer.imported;
  viewerClose('Signing in again.');
  viewer = freshViewer(imported);
  viewer.busy = true;
  viewer.url = url;
  viewer.signer = signer;
  viewer.borrowed = borrowed;
  viewerSay('Signing in to ' + url + '…');
  try {
    var me = await signer.getPublicKey();
    if (!HEX64.test(String(me))) throw new Error('The signer has no usable public key.');
    viewer.me = me;
    viewerShow();
    viewerLink('connecting', 'Signing in to ' + url + '…');
    await viewerAuthenticate(await viewerDial(url));
    await viewerLoad();
    viewerSay('');
    if (!viewerTicking) { viewerTicking = true; setTimeout(viewerTick, VIEWER_TICK_MS); }
  } catch (err) {
    viewerClose(err.message);
    if (!borrowed && signer.clear) signer.clear();
    viewer = freshViewer(imported);
    viewerShow();
    throw err;
  } finally {
    viewer.busy = false;
  }
}
function viewerSignOut() {
  viewerClose('Signed out.');
  if (!viewer.borrowed && viewer.signer && viewer.signer.clear) viewer.signer.clear();
  var tab = tabStorage();
  if (tab) tab.removeItem(VIEWER_TAB_KEY);
  viewer = freshViewer([]);
  $('viewer-keyring').value = '';
  $('viewer-import-status').textContent = '';
  $('viewer-search').value = '';
  $('viewer-hide-joins').checked = true;
  ['viewer-npub', 'viewer-relay-name'].forEach(function (id) { $(id).textContent = ''; });
  viewerLink('idle', 'Not connected');
  viewerDraw();
  viewerShow();
  viewerSay('Signed out. Nothing of that session is left in this tab.', 'good');
}
async function viewerRefresh() {
  if (!viewer.signer || viewer.busy) return;
  if (!viewer.ws) {
    viewerLink('connecting', 'Reconnecting to ' + viewer.url + '…');
    await viewerAuthenticate(await viewerDial(viewer.url));
  }
  await viewerLoad();
}
// A session this tab keeps (Keep signed in): signed in again when the Org viewer opens.
function viewerResume() {
  var tab = tabStorage(), raw = tab && tab.getItem(VIEWER_TAB_KEY);
  if (!raw || viewer.me || viewer.busy) return;
  var held;
  try { held = JSON.parse(raw); } catch (err) {
    tab.removeItem(VIEWER_TAB_KEY);
    log('Org viewer: the session this tab kept is unreadable (' + err.message + ') and was removed.', 'bad');
    return;
  }
  $('viewer-relay').value = held.relay;
  $('viewer-keep').checked = true;
  if (held.nsec) { $('viewer-nsec').value = held.nsec; viewerAction(function () { return viewerSignIn('key'); })(); }
  else if (held.extension && window.nostr) viewerAction(function () { return viewerSignIn('extension'); })();
}
// The Relay tab's session, offered where it signs in: this relay, by this name.
function viewerOffer() {
  var typed = String($('viewer-relay').value || '').trim().replace(/\/$/, '');
  $('viewer-session').hidden = !(state.member && state.signer && typed === RELAY_URL);
}
async function viewerImportRings() {
  var status = $('viewer-import-status'), rings;
  try { rings = ORG.readKeyrings($('viewer-keyring').value); }
  catch (err) { status.textContent = err.message; status.className = 'note bad'; throw err; }
  $('viewer-keyring').value = '';
  rings.forEach(function (ring) { viewer.imported.push(ring); });
  status.textContent = 'Imported ' + rings.map(function (r) { return '#' + r.topic + ' (' + r.epochs.size + ' epoch' + (r.epochs.size === 1 ? '' : 's') + ')'; }).join(', ') +
    ' into this tab’s memory.' + (viewer.ws ? '' : ' Sign in to read it.');
  status.className = 'note good';
  if (viewer.ws) await viewerLoad();
}

// --------------------------------------------------------------------- reading
function newestByD(events, relayKey) {
  var out = new Map();
  events.forEach(function (e) {
    if (relayKey && e.pubkey !== relayKey) return;
    var d = ORG.values(e, 'd')[0], held = d && out.get(d);
    if (d && (!held || e.created_at > held.created_at)) out.set(d, e);
  });
  return out;
}
async function viewerVerified(events, what, rejected) {
  var out = [];
  for (const e of events) {
    try { out.push(await ORG.verifyEvent(e)); }
    catch (err) { rejected.push({ id: e && e.id, what: what, reason: err.message }); }
  }
  return out;
}
// The whole read, from scratch: the keyrings sent to this key, the topics it is in, and
// every message and handoff of the topics it can open. Then a live tail on both.
async function viewerLoad() {
  var gen = ++viewer.gen, stale = function () { return gen !== viewer.gen; }, me = viewer.me;
  var decrypt = viewer.signer.nip44Decrypt || null, rejected = [], deliveries = [];
  viewerUnsubscribe();
  viewerLink('connecting', 'Opening the keyrings sent to this key…');
  var wraps = await viewerQueryAll({ kinds: [ORG.KIND.GIFT_WRAP], '#p': [me] });
  if (stale()) return;
  var wrapIds = new Set(wraps.map(function (w) { return w.id; }));
  if (!decrypt && wraps.length) {
    rejected.push({ id: '', what: 'gift wraps', reason: wraps.length + ' stay sealed: this extension offers no NIP-44 decryption. Import the keyring file, or sign in with the key.' });
  }
  for (const wrap of decrypt ? wraps : []) {
    try {
      await ORG.verifyEvent(wrap);
      var rumor = await ORG.unwrap(wrap, me, decrypt);
      if (rumor.kind === ORG.KIND.EPOCH_KEYS) deliveries.push(ORG.parseDelivery(rumor));
    } catch (err) { rejected.push({ id: wrap.id, what: 'gift wrap', reason: err.message }); }
    if (stale()) return;
  }
  // Group state is the relay's to sign; on its own origin the page knows the relay's key.
  var relayKey = viewer.url === RELAY_URL ? state.relayKey : null;
  var membership = newestByD(await viewerVerified(await viewerQuery({ kinds: [ORG.KIND.GROUP_MEMBERS], '#p': [me] }), 'group roster', rejected), relayKey);
  if (stale()) return;
  var ids = new Set(membership.keys());
  deliveries.forEach(function (d) { ids.add(d.topic); });
  viewer.imported.forEach(function (r) { ids.add(r.topic); });
  var topicIds = Array.from(ids).filter(function (id) { return /^[A-Za-z0-9_-]{1,64}$/.test(id); }).sort();
  var state39 = [], created = [];
  if (topicIds.length) {
    state39 = await viewerVerified(await viewerQuery({ kinds: [ORG.KIND.GROUP_META, ORG.KIND.GROUP_ADMINS], '#d': topicIds }), 'group state', rejected);
    created = await viewerVerified(await viewerQuery({ kinds: [ORG.KIND.CREATE_GROUP], '#h': topicIds }), 'group creation', rejected);
  }
  if (stale()) return;
  var metas = newestByD(state39.filter(function (e) { return e.kind === ORG.KIND.GROUP_META; }), relayKey);
  var admins = newestByD(state39.filter(function (e) { return e.kind === ORG.KIND.GROUP_ADMINS; }), relayKey);
  var creators = new Map();
  created.slice().sort(function (a, b) { return a.created_at - b.created_at; }).forEach(function (e) {
    var h = ORG.values(e, 'h')[0];
    if (h && !creators.has(h)) creators.set(h, e.pubkey);
  });
  // keyring.sync merges a delivery only from this key itself or an admin of the topic.
  function vouched(topic, author) {
    var list = admins.get(topic);
    return author === me || creators.get(topic) === author || (!!list && ORG.values(list, 'p').indexOf(author) >= 0);
  }
  var rings = new Map();
  deliveries.sort(function (a, b) { return a.at - b.at; }).forEach(function (d) {
    if (!vouched(d.topic, d.author)) {
      rejected.push({ id: '', what: 'keyring', reason: 'one for #' + d.topic + ' from ' + shortNpub(d.author) + ', who is not an admin of the topic: not used, as nostr-mailbox would not merge it' });
      return;
    }
    try { ORG.addRing(rings, d); } catch (err) { rejected.push({ id: '', what: 'keyring', reason: err.message }); }
  });
  viewer.imported.forEach(function (d) {
    try { ORG.addRing(rings, d); } catch (err) { rejected.push({ id: '', what: 'imported keyring', reason: err.message }); }
  });
  rings.forEach(function (r) {
    if (r.conflicts.length) rejected.push({ id: '', what: 'keyring', reason: '#' + r.topic + ' was given two keys for epoch ' + r.conflicts.join(', ') + '; each message opens with the one its MAC accepts' });
  });
  var topics = new Map();
  topicIds.forEach(function (id) {
    var meta = metas.get(id);
    topics.set(id, { id: id, name: (meta && ORG.values(meta, 'name')[0]) || id, ring: rings.get(id) || null, member: membership.has(id) });
  });
  var unlocked = topicIds.filter(function (id) { return rings.has(id); });
  viewerLink('connecting', 'Reading ' + unlocked.length + ' topic' + (unlocked.length === 1 ? '' : 's') + '…');
  var events = unlocked.length ? await viewerQueryAll({ kinds: [ORG.KIND.HANDOFF, ORG.KIND.MESSAGE], '#h': unlocked }) : [];
  if (stale()) return;
  viewer.rings = rings; viewer.topics = topics; viewer.rejected = rejected; viewer.wraps = wrapIds;
  viewer.records = []; viewer.seen = new Set();
  if (viewer.filter.topic && !topics.has(viewer.filter.topic)) viewer.filter.topic = null;
  var done = 0;
  for (const e of events) {
    await viewerIngest(e);
    if (stale()) return;
    done += 1;
    viewerLink('connecting', 'Checked and decrypted ' + done + ' of ' + events.length + ' events…');
  }
  viewer.link = 'live';
  viewerDraw();
  if (unlocked.length) viewerSubscribe({ kinds: [ORG.KIND.HANDOFF, ORG.KIND.MESSAGE], '#h': unlocked }, viewerArrived);
  viewerSubscribe({ kinds: [ORG.KIND.GIFT_WRAP], '#p': [me] }, viewerWrapArrived);
  viewerLink('live');
}
// One event, checked and decrypted, or the reason it is not shown.
async function viewerIngest(e) {
  if (!e || typeof e.id !== 'string' || viewer.seen.has(e.id)) return false;
  viewer.seen.add(e.id);
  var what = e.kind === ORG.KIND.HANDOFF ? 'handoff' : 'message';
  try {
    await ORG.verifyEvent(e);
    var h = ORG.values(e, 'h'), ring = h.length === 1 ? viewer.rings.get(h[0]) : null;
    if (!ring) throw new Error('this key holds no keyring for group ' + JSON.stringify(h));
    viewer.records.push(e.kind === ORG.KIND.HANDOFF ? ORG.decodeHandoff(e, ring) : ORG.decodeMessage(e, ring));
    return true;
  } catch (err) {
    viewer.rejected.push({ id: e.id, what: what, reason: err.message });
    return false;
  }
}
function viewerArrived(e) {
  var gen = viewer.gen;
  viewerIngest(e).then(function () { if (gen === viewer.gen) viewerSoon(); });
}
// A gift wrap while the viewer is open: a keyring for a new topic or epoch reads it all again.
function viewerWrapArrived(wrap) {
  if (!wrap || viewer.wraps.has(wrap.id)) return;
  viewer.wraps.add(wrap.id);
  var decrypt = viewer.signer && viewer.signer.nip44Decrypt;
  if (!decrypt) return;
  viewerAction(async function () {
    var rumor;
    try {
      await ORG.verifyEvent(wrap);
      rumor = await ORG.unwrap(wrap, viewer.me, decrypt);
      if (rumor.kind === ORG.KIND.EPOCH_KEYS) ORG.parseDelivery(rumor);
    } catch (err) {
      viewer.rejected.push({ id: wrap.id, what: 'gift wrap', reason: err.message });
      viewerSoon();
      return;
    }
    if (rumor.kind === ORG.KIND.EPOCH_KEYS) await viewerLoad();
  })();
}

// --------------------------------------------------------------------- drawing
function viewerSoon() {
  if (viewer.drawing) return;
  viewer.drawing = true;
  setTimeout(function () { viewer.drawing = false; if (viewer.me) viewerDraw(); }, 0);
}
function viewerTick() {
  if (viewer.me && viewer.journal) {
    var sum = ORG.summarize(viewer.journal.records);
    drawTopics(sum, now());
    drawSenders(sum, now());
  }
  setTimeout(viewerTick, VIEWER_TICK_MS);
}
function viewerShow() {
  var signedIn = !!viewer.me;
  $('viewer-signin').hidden = signedIn;
  $('viewer-org').hidden = !signedIn;
  $('viewer-relay-name').textContent = viewer.url || '';
  $('viewer-npub').textContent = signedIn ? shortNpub(viewer.me) : '';
  $('viewer-npub').title = signedIn ? npubOf(viewer.me) : '';
  viewerOffer();
}
function viewerSummary() {
  var n = viewer.journal ? viewer.journal.records.length : 0, open = 0, locked = 0;
  viewer.topics.forEach(function (t) { if (t.ring) open += 1; else locked += 1; });
  var link = viewer.link === 'live' ? 'Live' : viewer.link === 'closed' ? 'Disconnected' : 'Connecting';
  return link + ' · ' + n + ' message' + (n === 1 ? '' : 's') + ' across ' + open + ' topic' + (open === 1 ? '' : 's') +
    (locked ? ' · ' + locked + ' locked' : '');
}
function viewerLink(link, text) {
  viewer.link = link;
  $('viewer-live').dataset.state = link;
  $('viewer-status').textContent = text || viewerSummary();
}
function viewerFilter(name, value) {
  viewer.filter[name] = viewer.filter[name] === value ? null : value;
  viewerDraw();
}
function viewerPill(container, label, pressed, onClick, parts) {
  var b = el('button');
  b.type = 'button';
  b.appendChild(el('span', label));
  (parts || []).forEach(function (part) { b.appendChild(document.createTextNode(' ')); b.appendChild(el('span', part[0], part[1])); });
  b.setAttribute('aria-pressed', String(pressed));
  b.addEventListener('click', onClick);
  container.appendChild(b);
  return b;
}
function viewerDraw() {
  var j = ORG.journal(viewer.records), sum = ORG.summarize(j.records), at = now(), campaigns = new Set();
  viewer.journal = j;
  viewer.rings.forEach(function (r) { campaigns.add(r.campaign); });
  $('viewer-campaigns').textContent = Array.from(campaigns).sort().join(', ') || '–';
  $('viewer-handoffs').hidden = !sum.handoffs;
  $('viewer-handoffs').textContent = 'Handoff packets · ' + sum.handoffs;
  $('viewer-handoffs').setAttribute('aria-pressed', String(viewer.filter.kind === 'handoff'));
  drawTopics(sum, at);
  drawSenders(sum, at);
  drawFilters(sum);
  drawFeed(j);
  drawRejected();
  if (viewer.link === 'live') $('viewer-status').textContent = viewerSummary();
}
function drawTopics(sum, at) {
  var strip = $('viewer-topics'), total = 0;
  strip.textContent = '';
  sum.topics.forEach(function (t) { total += t.count; });
  viewerPill(strip, 'All topics', !viewer.filter.topic, function () { viewer.filter.topic = null; viewerDraw(); }, [[String(total), 'count']]);
  viewer.topics.forEach(function (topic, id) {
    if (!topic.ring) {
      var locked = viewerPill(strip, '#' + topic.name, false, function () {
        $('viewer-import-card').open = true;
        $('viewer-import-card').scrollIntoView();
      }, [['locked', 'ago']]);
      locked.dataset.locked = 'true';
      locked.title = 'No keyring for #' + id + ' has reached this key. Import its keyring file to read it.';
      return;
    }
    var stats = sum.topics.get(id) || { count: 0, last: 0 };
    var b = viewerPill(strip, '#' + topic.name, viewer.filter.topic === id, function () { viewerFilter('topic', id); },
      [[String(stats.count), 'count'], [stats.last ? ORG.ago(stats.last, at) : 'quiet', 'ago']]);
    b.title = '#' + id + ' · campaign ' + topic.ring.campaign + ' · epochs ' + ORG.heldEpochs(topic.ring).slice().reverse().join(', ');
  });
}
function drawSenders(sum, at) {
  var list = $('viewer-senders'), all = el('button', undefined, 'sender');
  list.textContent = '';
  all.type = 'button';
  all.appendChild(el('span', 'All senders', 'who'));
  all.appendChild(el('span', String(sum.senders.size), 'count'));
  all.setAttribute('aria-pressed', String(!viewer.filter.sender));
  all.addEventListener('click', function () { viewer.filter.sender = null; viewerDraw(); });
  list.appendChild(all);
  Array.from(sum.senders.values()).sort(function (a, b) { return b.last - a.last; }).forEach(function (row) {
    var who = row.sender, b = el('button', undefined, 'sender'), name = el('span', undefined, 'who');
    var badge = el('span', who.harness || 'no meta', 'harness');
    b.type = 'button';
    b.dataset.family = badge.dataset.family = ORG.harnessFamily(who.harness);
    name.appendChild(badge);
    name.appendChild(document.createTextNode(' ' + (who.legacy ? shortNpub(who.author)
      : [who.machine, who.session ? shortSession(who.session) : null].filter(Boolean).join(' · '))));
    b.appendChild(name);
    b.appendChild(el('span', String(row.count), 'count'));
    b.appendChild(el('span', (who.legacy ? 'a key without meta, before v0.4' : shortNpub(who.author)) + ' · ' + ORG.ago(row.last, at), 'where'));
    b.title = [who.harness, who.machine, who.session, npubOf(who.author)].filter(Boolean).join('\n');
    b.setAttribute('aria-pressed', String(viewer.filter.sender === who.id));
    b.addEventListener('click', function () { viewerFilter('sender', who.id); });
    list.appendChild(b);
  });
}
function drawFilters(sum) {
  var f = viewer.filter, harness = $('viewer-harness-filter'), urgency = $('viewer-urgency-filter'), kinds = $('viewer-kind-filter');
  harness.textContent = urgency.textContent = kinds.textContent = '';
  viewerPill(harness, 'All', f.harness === null, function () { f.harness = null; viewerDraw(); });
  Array.from(sum.harnesses.keys()).sort().forEach(function (h) {
    viewerPill(harness, h || 'no meta', f.harness === h, function () { viewerFilter('harness', h); }).dataset.family = ORG.harnessFamily(h);
  });
  viewerPill(urgency, 'All', !f.urgency, function () { f.urgency = null; viewerDraw(); });
  ORG.URGENCIES.slice().reverse().forEach(function (u) {
    viewerPill(urgency, u, f.urgency === u, function () { viewerFilter('urgency', u); }).dataset.urgency = u;
  });
  viewerPill(kinds, 'All', !f.kind, function () { f.kind = null; viewerDraw(); });
  sum.kinds.forEach(function (k) { viewerPill(kinds, k, f.kind === k, function () { viewerFilter('kind', k); }); });
  $('viewer-order').textContent = f.newestFirst ? 'Newest first' : 'Chronological';
  $('viewer-order').setAttribute('aria-pressed', String(f.newestFirst));
}
function drawFeed(j) {
  var f = viewer.filter, feed = $('viewer-feed'), shown = j.records.filter(function (m) { return ORG.matches(m, f); });
  feed.textContent = '';
  viewer.nodes = new Map();
  viewer.bodies = new Map();
  if (f.newestFirst) shown.reverse();
  shown.forEach(function (m) { feed.appendChild(viewerPost(m, j)); });
  var hidden = j.records.length - shown.length;
  $('viewer-shown').textContent = j.records.length
    ? 'Showing ' + shown.length + ' of ' + j.records.length + (hidden ? ' · ' + hidden + ' filtered out' : '') + '.'
    : viewer.topics.size ? 'No messages yet in the topics this key can read.' : 'This key is in no topic on this relay yet, and holds no keyring.';
  requestAnimationFrame(viewerMeasure);
}
// An Expand button only where the four-line preview actually cuts the body off.
function viewerMeasure() {
  viewer.bodies.forEach(function (pair) {
    if (pair.body.dataset.open !== 'true' && pair.body.scrollHeight <= pair.body.clientHeight) pair.button.hidden = true;
  });
}
function viewerCopy(label, text) {
  var b = el('button', label);
  b.type = 'button';
  b.addEventListener('click', function () {
    navigator.clipboard.writeText(text).then(function () { b.textContent = 'Copied'; }, function () { b.textContent = 'Select & copy'; });
  });
  b.addEventListener('blur', function () { b.textContent = label; });
  return b;
}
function viewerPost(m, j) {
  var who = ORG.senderOf(m), urgency = ORG.effectiveUrgency(m), li = el('li', undefined, 'post');
  li.dataset.family = ORG.harnessFamily(who.harness);
  li.dataset.urgency = urgency;
  if (viewer.target === m.id) li.dataset.target = 'true';
  var head = el('div', undefined, 'post-head');
  if (who.harness) {
    var badge = el('button', who.harness, 'harness');
    badge.type = 'button';
    badge.title = 'Show only ' + who.harness;
    badge.addEventListener('click', function () { viewerFilter('harness', who.harness); });
    head.appendChild(badge);
  } else head.appendChild(el('span', 'no meta', 'harness'));
  if (who.machine) head.appendChild(el('span', who.machine, 'chip'));
  if (who.session) {
    var session = el('button', shortSession(who.session), 'chip');
    session.type = 'button';
    session.title = 'Session ' + who.session + ': show only this session';
    session.addEventListener('click', function () { viewerFilter('sender', who.id); });
    head.appendChild(session);
  }
  var key = el('span', shortNpub(m.author), 'npub mono');
  key.title = npubOf(m.author);
  head.appendChild(key);
  var time = el('time', ORG.localStamp(m.created_at));
  time.dateTime = new Date(m.created_at * 1000).toISOString();
  time.title = ORG.utcStamp(m.created_at);
  head.appendChild(time);
  li.appendChild(head);

  var route = el('div', undefined, 'post-route');
  if (!viewer.filter.topic) route.appendChild(el('span', '#' + m.topic, 'chip'));
  if (m.channel && m.channel !== 'bus') route.appendChild(el('span', m.channel, 'chip'));
  route.appendChild(el('span', m.type === 'handoff' ? 'handoff packet' : m.kind, 'kind'));
  var level = el('span', urgency, 'urgency');
  level.dataset.urgency = urgency;
  level.title = m.urgency ? 'Set by its author' : 'Implied by its kind and addressing';
  route.appendChild(level);
  m.to.forEach(function (to) { route.appendChild(el('span', '→ ' + to, 'chip')); });
  if (m.reply_to) {
    var parent = j.parentOf(m), reply = el('button', undefined, 'reply-link');
    reply.type = 'button';
    reply.textContent = '↩ reply to ' + (parent ? '“' + (parent.subject || parent.body.split('\n')[0]) + '”' : m.reply_to.slice(0, 8) + '…');
    if (parent) reply.addEventListener('click', function () { viewerShowParent(parent.id); });
    else { reply.disabled = true; reply.title = 'That message is not among what this key can read.'; }
    route.appendChild(reply);
  }
  var copies = j.copies.get(m.id);
  if (copies > 1) route.appendChild(el('span', copies + ' copies · the earliest shown', 'chip'));
  li.appendChild(route);

  if (m.subject) li.appendChild(el('h4', m.subject, 'post-subject'));
  var foot = el('div', undefined, 'post-foot');
  if (m.type === 'handoff') {
    var packet = el('dl', undefined, 'packet');
    ORG.HANDOFF_FIELDS.forEach(function (pair) { packet.appendChild(el('dt', pair[1])); packet.appendChild(el('dd', m.fields[pair[0]])); });
    li.appendChild(packet);
  } else {
    var body = el('p', m.body, 'post-body'), open = viewer.expanded.has(m.id), toggle = el('button', open ? 'Collapse' : 'Expand');
    body.dataset.open = String(open);
    toggle.type = 'button';
    toggle.addEventListener('click', function () {
      var now = body.dataset.open !== 'true';
      body.dataset.open = String(now);
      toggle.textContent = now ? 'Collapse' : 'Expand';
      if (now) viewer.expanded.add(m.id); else viewer.expanded.delete(m.id);
    });
    li.appendChild(body);
    foot.appendChild(toggle);
    viewer.bodies.set(m.id, { body: body, button: toggle });
  }
  m.refs.forEach(function (ref) {
    var shown = ORG.refLabel(ref), chip = el('span', shown.text, 'chip');
    chip.title = shown.title;
    foot.appendChild(chip);
  });
  Object.keys(m.extra).forEach(function (name) {
    var chip = el('span', '+ ' + name, 'chip');
    chip.title = 'A field this viewer does not know yet: ' + JSON.stringify(m.extra[name]);
    foot.appendChild(chip);
  });
  foot.appendChild(viewerCopy('Copy ID', m.id));
  foot.appendChild(viewerCopy('Copy body', m.body));
  li.appendChild(foot);
  viewer.nodes.set(m.id, li);
  return li;
}
function viewerShowParent(id) {
  var f = viewer.filter;
  if (!viewer.nodes.has(id)) {
    f.topic = f.sender = f.harness = f.urgency = f.kind = null;
    f.text = '';
    f.hideJoins = false;
    $('viewer-search').value = '';
    $('viewer-hide-joins').checked = false;
  }
  viewer.target = id;
  viewerDraw();
  var node = viewer.nodes.get(id);
  if (node) node.scrollIntoView({ block: 'center' });
}
function drawRejected() {
  var list = $('viewer-rejected'), n = viewer.rejected.length;
  $('viewer-rejected-card').hidden = !n;
  $('viewer-rejected-summary').textContent = n + ' item' + (n === 1 ? '' : 's') + ' not shown, and why';
  list.textContent = '';
  viewer.rejected.forEach(function (r) {
    list.appendChild(el('li', (r.id ? r.id.slice(0, 12) + '… · ' : '') + r.what + ': ' + r.reason));
  });
}

function browserSigner(imported) {
  let secret;
  if (imported !== undefined) {
    secret = unhex(decodeKey('nsec', imported));
  } else {
    do { secret = randomBytes(32); } while (big(secret) === 0n || big(secret) >= N);
  }
  const pubkey = hexOf(getPublicKey(secret));
  if (imported === undefined) {
    $('backup-key').textContent = encodeKey('nsec', hexOf(secret));
    $('backup').hidden = false;
  }
  // Pairwise NIP-44 for the Org viewer's gift wraps: the ECDH runs here, beside the
  // secret, and only the plaintext leaves.
  const conversations = new Map();
  return {
    getPublicKey: () => pubkey,
    clear: () => { secret.fill(0); conversations.clear(); },
    async signEvent(template) {
      const event = { ...template, pubkey: pubkey };
      const bytes = await sha256(utf8(JSON.stringify([0, pubkey, event.created_at, event.kind, event.tags, event.content])));
      event.id = hexOf(bytes);
      event.sig = hexOf(await schnorrSign(bytes, secret));
      return event;
    },
    async nip44Decrypt(peer, payload) {
      if (!conversations.has(peer)) conversations.set(peer, ORG.conversationKey(secret, peer));
      return ORG.nip44Decrypt(payload, conversations.get(peer));
    }
  };
}
// A NIP-07 extension signs, and decrypts with NIP-44 when it offers that: the key stays in it.
function extensionSigner(ext) {
  const nip44 = ext.nip44 && typeof ext.nip44.decrypt === 'function' ? ext.nip44 : null;
  return { getPublicKey: () => ext.getPublicKey(), signEvent: (e) => ext.signEvent(e),
           nip44Decrypt: nip44 ? (peer, payload) => nip44.decrypt(peer, payload) : null };
}

// BEGIN invite-link reader
// tests/test_hydrate.py runs this block under Node. It reads what a nostr-mailbox invite link
// carries in its fragment, which a browser never sends to a server:
//   #nm1_...[&topic=...&role=...&ticket=...]  the join_url of 'invite' and 'topic invite'
//   #join=nm1_...[&topic=...]                 the web console's web_link
//   #invite=<code>                            a bare relay invite code
// and the nm1_ token itself: base64url of the JSON that 'crosswire join' reads.
// It returns null when the fragment holds no invite, and throws when it holds one it
// cannot read. It never sends, stores or logs the token.
function readInviteLink(fragment, includeBundle) {
  var frag = String(fragment || '').replace(/^#/, '');
  var token = null;
  if (frag.indexOf('nm1_') === 0) {
    var at = frag.indexOf('&');
    token = at < 0 ? frag : frag.slice(0, at);
    frag = at < 0 ? '' : frag.slice(at + 1);
  }
  var params = new URLSearchParams(frag);
  token = token || params.get('join');
  var hint = { topic: params.get('topic'), role: params.get('role') };
  if (!token) {
    var code = params.get('invite');
    return code ? { token: null, code: code, topic: hint.topic, role: hint.role } : null;
  }
  if (!/^nm1_[A-Za-z0-9_-]+$/.test(token)) throw new Error('the invite link is incomplete');
  var body = token.slice(4), bundle;
  try {
    var bin = atob(body.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - body.length % 4) % 4));
    var bytes = Uint8Array.from(bin, function (c) { return c.charCodeAt(0); });
    bundle = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch (err) {
    throw new Error('the invite could not be decoded');
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) throw new Error('the link contains no invite');
  if (bundle.schema !== 'cf.transport/1') throw new Error('this invite format is unsupported');
  if (typeof bundle.code !== 'string' || bundle.code === '') throw new Error('the invite code is missing');
  // The relay's public name: relay_auth_url when the inviter dials it by another address.
  var named = typeof bundle.relay_auth_url === 'string' ? bundle.relay_auth_url : bundle.relay;
  var relay;
  try { relay = new URL(named); } catch (err) { throw new Error('the invite is missing a valid relay address'); }
  if (relay.protocol !== 'wss:' && relay.protocol !== 'ws:') throw new Error('the invite uses an unsupported relay address');
  return {
    ...(includeBundle ? { bundle: bundle } : {}),
    token: token, code: bundle.code, relay: named, host: relay.host.toLowerCase(),
    campaign: typeof bundle.campaign === 'string' ? bundle.campaign : null,
    member: typeof bundle.member === 'string' ? bundle.member : null,
    topic: typeof bundle.topic === 'string' ? bundle.topic : hint.topic,
    role: hint.role,
    // A topic invite also carries group admission credentials.
    channel: typeof bundle.group_code === 'string' || (!!bundle.epochs && typeof bundle.epochs === 'object'),
  };
}
// END invite-link reader

// --------------------------------------------------------------- this browser
// A room's key, for one member: ROOM_KEY_PREFIX + <member's hex key> + '/' + <room>. Kept in this
// browser's storage (ui.js storage()), which is why this file is never part of the hosted page.
var ROOM_KEY_PREFIX = 'nostr-relay-deploy/room-key/';
function roomKey(room) {
  var store = storage(), name = ROOM_KEY_PREFIX + state.me + '/' + room;
  var held = store && store.getItem(name);
  if (held !== null && held !== undefined && held !== '') {
    if (!HEX64.test(held)) throw new Error('The saved key for #' + room + ' is invalid. To start over with a new room key, remove ' + name + ' from browser storage.');
    return { hex: held, fresh: false };
  }
  var hex = freshRoomKey();
  if (store) store.setItem(name, hex);
  else log('The browser couldn’t save the key for #' + room + '. The next invite will open a different channel.', 'bad');
  return { hex: hex, fresh: true };
}
function listRooms() {
  var list = $('rooms'), store = storage(), mine = ROOM_KEY_PREFIX + state.me + '/';
  list.textContent = '';
  if (!store || !state.me) return;
  for (var i = 0; i < store.length; i++) {
    var name = store.key(i);
    if (name && name.indexOf(mine) === 0) { var o = el('option'); o.value = name.slice(mine.length); list.appendChild(o); }
  }
}

// ------------------------------------------------------------------ invite links
function readGateInvite(fragment) {
  const link = readInviteLink(fragment, true);
  if (!link || !link.token || !forThisRelay(link)) return link;
  const bundle = link.bundle;
  if (bundle.campaign_key !== undefined && !HEX64.test(bundle.campaign_key)) throw new Error('Invalid campaign key.');
  if (bundle.campaign_key) roomSlug(bundle.campaign);
  if (link.channel || bundle.redeem !== undefined || bundle.group_code !== undefined || bundle.epochs !== undefined) {
    link.channel = true;
    const role = bundle.role || 'read-write';
    if (typeof bundle.topic !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(bundle.topic) || bundle.keyring !== bundle.topic ||
        typeof bundle.campaign !== 'string' || !ROOM.test(bundle.campaign) || !bundle.group_code || typeof bundle.group_code !== 'string' ||
        !HEX64.test(bundle.owner) || !HEX64.test(bundle.redeem) || !['read-only', 'read-write', 'write-only'].includes(role)) {
      throw new Error('Incomplete topic credentials. Ask the topic’s owner for a fresh invite.');
    }
    scalar(unhex(bundle.redeem)); // Validate before spending the relay claim.
    if (role === 'write-only') {
      if (bundle.epochs !== undefined || bundle.current !== undefined) throw new Error('Unexpected keys in a write-only invite.');
    } else {
      const epochs = bundle.epochs && !Array.isArray(bundle.epochs) ? Object.entries(bundle.epochs) : [];
      if (!epochs.length || epochs.some(([n, key]) => !/^[1-9][0-9]*$/.test(n) || !Number.isSafeInteger(Number(n)) || !HEX64.test(key)) ||
          bundle.current !== Math.max(...epochs.map(([n]) => Number(n)))) throw new Error('Invalid topic keys.');
    }
  }
  return link;
}
function takeInviteLink() {
  if (!/^#(?:nm1_|join=|invite=)/.test(location.hash)) return null;
  var fragment = location.hash;
  // Off the address bar and out of the history: until it is redeemed, the token is a
  // bearer secret.
  history.replaceState(null, '', location.pathname + location.search);
  try { return readGateInvite(fragment); } catch (err) { return { error: err.message }; }
}
// Parse before selecting a signer or opening a socket.
function pastedInvite(given) {
  var at = given.indexOf('#');
  var link;
  try { link = readGateInvite(at < 0 ? given : given.slice(at)); } catch (err) { link = { error: err.message }; }
  if (link === null) {
    if (at >= 0 || !/^[A-Za-z0-9_-]+$/.test(given)) return { error: 'Enter an invite link or code.' };
    link = { token: null, code: given, topic: null, role: null };
  }
  if (given.includes('://') && !link.token && !link.error) {
    try {
      if (new URL(given).host !== location.host) link.error = 'The claim link names another relay';
    } catch { link.error = 'Invalid invite URL'; }
  }
  return link;
}
function forThisRelay(link) { return !link.token || canonicalRelay(link.relay) === RELAY_URL; }
function usableHere(link) { return !link.error && !/^nsec1/i.test(link.code) && forThisRelay(link); }
function renderLink() {
  var link = state.link;
  $('link-command').textContent = '';
  $('link-card').hidden = !link;
  $('link-switch-row').hidden = true;
  if (!link) return;
  var about = $('link-about'), next = $('link-next');
  next.className = '';
  $('link-cli').hidden = true;
  if (link.code && /^nsec1/i.test(link.code)) {
    $('returning').open = true;
    about.textContent = 'Enter your nsec in the secret-key sign-in field.';
    next.textContent = '';
    return;
  }
  if (link.error) {
    about.textContent = 'Ask the sender for a new invite link.';
    next.textContent = '';
    return;
  }
  if (link.token) {
    $('link-command').textContent = 'crosswire join ' + link.token;
    $('link-cli').hidden = false;
  }
  if (!forThisRelay(link)) {
    var externalTarget = link.relay ? allowedBrowserRelay(link.relay) : null;
    if (externalTarget) {
      var targetHost = new URL(externalTarget).host;
      about.textContent = 'This invite is for self-hosted relay ' + externalTarget + ' (not ' + RELAY_URL + ').';
      next.textContent = 'Connect your browser directly to ' + targetHost + ' to enroll with zero custody — ' +
        location.host + ' never sees your keys, invite token or messages.';
      $('link-switch').textContent = 'Connect directly to ' + targetHost + ' & enroll';
      $('link-switch-row').hidden = false;
      $('link-card').open = true;
    } else {
      about.textContent = 'This invite belongs to ' + link.relay + '. Browsers cannot open plaintext ws:// to a remote relay — use the CLI command below over your private network, or ask for a wss:// invite.';
      next.textContent = '';
      $('link-card').open = true;
      $('link-cli').open = true;
    }
    return;
  }
  var where = link.campaign ? 'campaign ' + link.campaign + ' on this relay' : 'this relay';
  if (link.channel) {
    about.textContent = 'An invite to #' + link.topic + ' in ' + where + ' (' + (link.bundle.role || 'read-write') + ').';
    next.textContent = 'Redeem the invite to join this topic with your signing key. Keep the original link as a backup.';
    return;
  }
  about.textContent = 'An invite to ' + where + (link.member ? ', for ' + link.member : '') +
    (link.topic ? '. After joining, request access to #' + link.topic : '') + '.';
  if (link.spent) { next.textContent = 'The relay accepted this invite.'; next.className = 'good'; }
  else next.textContent = state.me ? 'Redeem with ' + short(state.me) + '.' : 'Redeem here to enroll your signing key.';
}

function switchRelay(nextUrl) {
  var target = nextUrl ? allowedBrowserRelay(nextUrl) : HOST_RELAY_URL;
  if (!target) {
    $('byo-error').textContent = 'Enter a valid wss:// relay URL (for example wss://relay.example.com).';
    return false;
  }
  $('byo-error').textContent = '';
  if (state.ws) disconnect('Switched relay.');
  if (state.signer && state.signer.clear) state.signer.clear();
  state.signer = null;
  state.relayKey = null;
  state.gated = false;
  $('backup').hidden = true;
  $('backup-key').textContent = '';
  RELAY_URL = target;
  $('relay-url').textContent = RELAY_URL;
  $('invite-relay').textContent = RELAY_URL;
  $('byo-url').value = isExternalRelay() ? RELAY_URL : '';
  $('byo-host').textContent = isExternalRelay() ? new URL(RELAY_URL).host : '';
  $('byo-banner').hidden = !isExternalRelay();
  $('byo-clear').hidden = !isExternalRelay();
  if ($('viewer-relay')) $('viewer-relay').value = RELAY_URL;
  if (!nextUrl && state.link && state.link.relay && canonicalRelay(state.link.relay) !== HOST_RELAY_URL) {
    state.link = null;
    $('open-token').value = '';
  } else if (state.link && state.link.token) {
    try { state.link = readGateInvite('#' + state.link.token); } catch (err) { state.link = { error: err.message }; }
  }
  if (typeof renderAccount === 'function') renderAccount();
  render();
  readInfo().catch(unreachable);
  return true;
}

// ------------------------------------------------------------ pair a coding agent
// BEGIN join link
// tests/test_hydrate.py runs this block under Node. Where an invite link points: the console's
// own /join/ page, with the token in the fragment, which a browser never sends to a server.
function joinUrl(token) { return location.origin + '/join/#' + token; }
// END join link

// --------------------------------------------------------------------- the wire
function send(message) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) throw new Error('Connection closed. Sign in again.');
  state.ws.send(JSON.stringify(message));
}
function waitFor(map, id, write) {
  return new Promise(function (resolve, reject) {
    const timer = setTimeout(() => {
      map.delete(id);
      reject(new Error('The relay did not answer in time. Reconnect and try again.'));
    }, 20000);
    map.set(id, {
      events: [],
      resolve(value) { clearTimeout(timer); resolve(value); },
      reject(err) { clearTimeout(timer); reject(err); }
    });
    try { if (write) write(); } catch (err) {
      map.get(id).reject(err);
      map.delete(id);
    }
  });
}
function disconnect(reason) {
  const ws = state.ws;
  state.ws = null;
  state.me = null;
  state.member = false;
  state.membershipSub = null;
  for (const map of [state.pending, state.subs]) {
    for (const request of map.values()) request.reject(new Error(reason));
    map.clear();
  }
  if (ws) ws.close();
  $('topic-grant').hidden = $('topic-export').hidden = true;
  $('topic-keys').textContent = $('topic-status').textContent = '';
  $('join-topic').disabled = $('join-topic').hidden = false;
  render();
  $('whoami').textContent = reason;
}
function onFrame(frame) {
  var verb = frame[0], id = frame[1];
  if (verb === 'AUTH' && typeof id === 'string' && id.length) {
    const waiting = state.pending.get('challenge');
    if (waiting) { state.pending.delete('challenge'); waiting.resolve(id); }
    return;
  }
  if (verb === 'OK') {
    log((frame[2] ? 'accepted ' : 'refused ') + short(id) + (frame[3] ? ': ' + frame[3] : ''), frame[2] ? 'good' : 'bad');
    var done = state.pending.get(id);
    if (done) { state.pending.delete(id); done.resolve({ ok: frame[2] === true, message: frame[3] }); }
    return;
  }
  if (verb === 'EVENT' || verb === 'EOSE' || verb === 'CLOSED') {
    var sub = state.subs.get(id);
    if (!sub) {
      if (verb === 'CLOSED' && id === state.membershipSub) disconnect(frame[2] || 'Membership subscription closed.');
      return;
    }
    if (verb === 'EVENT') { sub.events.push(frame[2]); return; }
    state.subs.delete(id);
    if (verb === 'EOSE') {
      if (id !== state.membershipSub) send(['CLOSE', id]);
      sub.resolve(sub.events);
    } else {
      if (id === state.membershipSub) state.membershipSub = null;
      sub.reject(new Error(frame[2] || 'The relay closed the subscription.'));
    }
    return;
  }
  if (verb === 'NOTICE') log('notice: ' + frame[1], 'bad');
}
function query(filter, monitorMembership) {
  var id = 'c' + (++state.seq);
  if (monitorMembership) state.membershipSub = id;
  return waitFor(state.subs, id, () => send(['REQ', id, filter]));
}
async function signed(kind, tags, content) {
  const ws = state.ws;
  var e = await state.signer.signEvent({ kind: kind, created_at: now(), tags: tags, content: content || '' });
  if (!ws || ws !== state.ws) throw new Error('The signing session ended.');
  if (state.me && e.pubkey !== state.me) throw new Error('The signer changed its public key. Sign out and sign in again.');
  return e;
}
async function publish(kind, tags, content) {
  var e = await signed(kind, tags, content);
  var answer = await waitFor(state.pending, e.id, () => send(['EVENT', e]));
  if (!answer.ok) throw new Error(answer.message || 'The relay refused the event.');
  return answer;
}
function connect() {
  const ws = new WebSocket(RELAY_URL);
  state.ws = ws;
  ws.onmessage = (m) => { if (ws === state.ws) onFrame(JSON.parse(m.data)); };
  ws.onerror = () => { if (ws === state.ws) disconnect('Cannot reach ' + RELAY_URL); };
  ws.onclose = () => { if (ws === state.ws) disconnect('The relay connection closed. Reconnect with this key.'); };
  return waitFor(state.pending, 'challenge');
}

// ------------------------------------------------------------------------ NIP-11
function facts(info) {
  var list = $('facts');
  list.textContent = '';
  var lim = info.limitation || {};
  [['auth required', String(lim.auth_required === true)],
   ['members only', String(lim.membership_required === true)],
   ['NIPs', (info.supported_nips || []).join(', ')],
   ['relay key', state.relayKey ? short(state.relayKey) : 'not advertised']].forEach(function (pair) {
    var d = el('div'); d.appendChild(el('dt', pair[0])); d.appendChild(el('dd', pair[1])); list.appendChild(d);
  });
  var gated = lim.auth_required === true && lim.membership_required === true;
  state.gated = gated;
  $('gate-state').textContent = gated ? 'invite-only' : 'unconfirmed';
  $('rooms-status').textContent = (info.supported_nips || []).includes(29) ? 'NIP-29 rooms' : 'NIP-29 not advertised';
}
function relaySoftwareLabel(info) {
  var sw = String(info.software || '').trim();
  if (/^(?:git\+)?https?:\/\//i.test(sw)) {
    sw = sw.replace(/\.git$/i, '').replace(/\/+$/, '').split('/').pop() || '';
  }
  var ver = String(info.version || '').trim().split('+')[0];
  return [sw, ver].filter(Boolean).join(' ');
}
async function readInfo() {
  if (isExternalRelay()) {
    state.relayKey = null;
    state.gated = false;
    $('relay-name').textContent = new URL(RELAY_URL).host;
    var extSw = $('relay-software');
    extSw.textContent = 'direct · zero custody';
    extSw.title = RELAY_URL;
    $('relay-state').textContent = 'direct';
    $('gate-state').textContent = 'checked on connect';
    $('rooms-status').textContent = 'NIP-29 rooms';
    $('facts').textContent = '';
    return;
  }
  var r = await fetch('/', { headers: { Accept: 'application/nostr+json' } });
  if (!r.ok) throw new Error('NIP-11 answered HTTP ' + r.status);
  var info = await r.json();
  state.relayKey = info.self || info.pubkey || null;
  const name = info.name || 'Relay console';
  $('relay-name').textContent = name.startsWith(location.host + ' · ') ? location.host : name;
  var swEl = $('relay-software');
  swEl.textContent = relaySoftwareLabel(info);
  var rawSw = [info.software, info.version].filter(Boolean).join(' ');
  if (rawSw) swEl.title = rawSw;
  $('relay-state').textContent = 'online';
  facts(info);
}
function unreachable(err) {
  $('relay-state').textContent = 'unreachable';
  $('gate-state').textContent = 'unverified';
  $('rooms-status').textContent = 'NIP-29 unverified';
  log(err.message, 'bad');
}

// --------------------------------------------------------------- sign in, enrol
async function signIn() {
  if (state.ws) disconnect('Reconnecting…');
  const signer = state.signer;
  const me = await signer.getPublicKey();
  if (!HEX64.test(me) || signer !== state.signer) throw new Error('The signing key is unavailable.');
  var challenge = await connect();
  var proof = await signed(22242, [['relay', RELAY_URL], ['challenge', challenge]], '');
  if (proof.pubkey !== me) throw new Error('The signer returned a different public key.');
  var answer = await waitFor(state.pending, proof.id, () => send(['AUTH', proof]));
  if (!answer.ok) throw new Error('The relay refused sign-in: ' + answer.message);
  if (isExternalRelay()) {
    state.gated = true;
    $('relay-state').textContent = 'online';
    $('gate-state').textContent = 'invite-only';
  }
  state.me = me;
  await probeMembership();
}
async function probeMembership() {
  // Both relay implementations gate every REQ on NIP-43 membership. Keep this empty
  // subscription open after EOSE so a relay closing it on revocation locks the UI.
  try { await query({ ids: ['0'.repeat(64)] }, true); }
  catch (err) {
    state.member = false;
    if (!err.message.startsWith('restricted:')) {
      disconnect(err.message);
      throw err;
    }
    render();
    return;
  }
  if (!state.ws || !state.me || !state.membershipSub) throw new Error('The membership check was interrupted.');
  state.member = true;
  listRooms();
  render();
}
async function joinTopic() {
  const link = state.link;
  if (!state.member || !link || !link.channel || !usableHere(link)) return;
  const grant = link.bundle;
  const button = $('join-topic');
  button.disabled = true;
  try {
    // The keeper verifies this proof to bind the invite and its role to this seat.
    const msg = await sha256(concat(utf8('nostr-mailbox/topic-redeem/v1'), await sha256(utf8(grant.group_code)), unhex(state.me)));
    const proof = hexOf(await schnorrSign(msg, unhex(grant.redeem)));
    await publish(9021, [['h', grant.topic], ['code', grant.group_code], ['proof', proof]], '');
    const seats = await query({ kinds: [39002], '#d': [grant.topic], '#p': [state.me] });
    if (!byD(seats, 39002).has(grant.topic)) throw new Error('The relay has not confirmed the topic roster yet.');
    const ring = { schema: 'cf.keyring-file/1', name: grant.topic, campaign: grant.campaign,
      owner: state.me, relay: RELAY_URL, authorities: [grant.owner], epochs: grant.epochs || {}, current: grant.current || 0, seen: [] };
    $('topic-keys').textContent = JSON.stringify(ring, null, 2);
    $('topic-status').textContent = 'Joined as ' + (grant.role || 'read-write') + '.';
    $('topic-export').hidden = !grant.epochs;
    button.hidden = true;
    link.spent = true;
  } catch (err) {
    $('topic-status').textContent = err.message;
    button.disabled = false;
  }
}
async function enter(mode) {
  if (state.busy || state.member) return;
  state.busy = true;
  render();
  try {
    const claiming = mode === 'claim';
    if (claiming && $('open-token').value.trim()) {
      state.link = pastedInvite($('open-token').value.trim());
      $('open-token').value = '';
    }
    if (claiming && (!state.link || !usableHere(state.link))) {
      render();
      $('whoami').textContent = 'Use an invite issued for this relay.';
      return;
    }
    if (!isExternalRelay() && !state.gated) {
      await readInfo();
      if (!state.gated) throw new Error('The relay does not advertise authenticated, invite-only access.');
    }
    if (!state.signer) {
      if (mode === 'extension' || (claiming && $('use-extension').checked)) {
        if (!window.nostr) throw new Error('No browser key extension (such as Alby or nos2x) found. Use a browser key or enter your nsec.');
        state.signer = extensionSigner(window.nostr);
      } else if (mode === 'import') {
        const secret = $('nsec').value;
        $('nsec').value = '';
        state.signer = browserSigner(secret);
      } else {
        state.signer = browserSigner();
      }
    }
    gateControls();
    if (!state.me || mode === 'resume') await signIn();
    if (claiming && !state.member) {
      const code = state.link.code;
      $('whoami').textContent = 'Redeeming invite…';
      await publish(28934, [['-'], ['claim', code]], '');
      state.link.spent = true;
      await probeMembership();
      if (!state.member) throw new Error('The relay accepted the claim but could not confirm membership. Reconnect to check.');
    }
    if (state.member) {
      const link = state.link;
      if (link && link.channel && usableHere(link)) {
        $('topic-grant').hidden = false;
        $('topic-title').textContent = 'Topic invite · #' + link.topic;
        if (claiming) await joinTopic();
      } else if (claiming && link.bundle && link.bundle.campaign_key) {
        // A room invite carries the existing bus key. Never replace a held room key.
        const room = roomSlug(link.campaign), name = ROOM_KEY_PREFIX + state.me + '/' + room;
        if (kept && !kept.getItem(name)) kept.setItem(name, link.bundle.campaign_key);
        $('room').value = room;
        listRooms();
      }
      await loadGroups();
      await loadMail();
    }
  } catch (err) {
    if (!state.me && state.ws) disconnect(err.message);
    render();
    $('whoami').textContent = err.message;
    $('returning').open = true;
    log(err.message, 'bad');
  } finally {
    state.busy = false;
    gateControls();
  }
}
function signOut() {
  if (state.signer && state.signer.clear) state.signer.clear();
  state.signer = null;
  state.link = null;
  $('backup-key').textContent = '';
  $('backup').hidden = true;
  $('nsec').value = '';
  $('open-token').value = '';
  disconnect('Signed out.');
  history.replaceState(null, '', '/');
  location.reload(); // Discard pending UI work and all member data.
}
// A whole nm1_ token for the room: the relay's single-use code, packed with the
// room's declaration and key, and the command that joins an agent with it.
async function mint() {
  var room = roomSlug($('room').value);
  if (!state.member) throw new Error('Join the relay before creating an invite.');
  var events = await query({ kinds: [28935], limit: 1 });
  var invite = events[0];
  if (!invite) throw new Error('The relay didn’t return an invite.');
  if (state.relayKey && invite.pubkey !== state.relayKey) throw new Error('The invite’s signing key differs from the relay’s published key.');
  var code = tagValue(invite, 'claim');
  if (!code) throw new Error('The invite is missing its claim code.');
  var key = roomKey(room);
  var token = packInvite({ relay: RELAY_URL, campaign: room, operator: state.me, campaignKey: key.hex, code: code });
  $('invite-code').textContent = code;
  $('invite-link').textContent = joinUrl(token);
  $('invite-out').hidden = false;
  $('room').value = room;
  listRooms();
  $('mint-status').textContent = 'The invite for #' + room + ' uses ' + (key.fresh ? 'a new room key.' : 'the existing room key.') +
    ' Send the link to one person or agent.';
  $('mint-status').className = 'note good';
  $('local-command').textContent = "crosswire join '" + joinUrl(token) + "' && crosswire watch bus";
  $('local-command-box').hidden = false;
}

// ------------------------------------------------------------------------ groups
function flagsOf(meta) { return ['private', 'restricted', 'closed', 'hidden'].filter(function (f) { return meta && meta.tags.some(function (t) { return t[0] === f; }); }); }
function rolesOf(admins, pk) {
  if (!admins) return [];
  var t = admins.tags.find(function (x) { return x[0] === 'p' && x[1] === pk; });
  return t ? t.slice(2) : [];
}
function byD(events, kind) {
  var out = new Map();
  events.filter(function (e) { return e.kind === kind && e.pubkey === state.relayKey; }).forEach(function (e) { out.set(tagValue(e, 'd'), e); });
  return out;
}
function counted() {
  var c = state.counts;
  $('seen-count').textContent = c.groups === null && c.mail === null ? '–' :
    (c.groups === null ? '–' : c.groups) + ' · ' + (c.mail === null ? '–' : c.mail);
}
async function loadGroups() {
  var seats = await query({ kinds: [39002], '#p': [state.me] });
  var ids = byD(seats, 39002);
  state.counts.groups = ids.size;
  counted();
  var rows = $('group-rows');
  rows.textContent = '';
  if (ids.size === 0) { var r = el('tr'); var td = cell(r, 'You haven’t joined any groups yet.'); td.colSpan = 4; rows.appendChild(r); return; }
  var state39 = await query({ kinds: [39000, 39001], '#d': Array.from(ids.keys()) });
  var metas = byD(state39, 39000), admins = byD(state39, 39001);
  ids.forEach(function (_members, id) {
    var meta = metas.get(id), row = el('tr');
    var name = el('span'); name.appendChild(el('strong', (meta && tagValue(meta, 'name')) || id));
    if (meta && tagValue(meta, 'name')) name.appendChild(el('span', '  ' + id, 'muted mono'));
    cell(row, name);
    var flags = el('span'); flagsOf(meta).forEach(function (f) { flags.appendChild(el('span', f, 'tag')); });
    cell(row, flags);
    cell(row, rolesOf(admins.get(id), state.me).join(', ') || 'member');
    var open = el('button', 'Open'); open.type = 'button';
    open.addEventListener('click', action(function () { return openGroup(id); }));
    cell(row, open);
    rows.appendChild(row);
  });
}
function randomId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(8)), function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}
async function createGroup() {
  var id = $('create-id').value.trim() || randomId();
  await publish(9007, [['h', id]], '');
  $('create-id').value = '';
  await loadGroups();
  await openGroup(id);
}
async function requestJoin() {
  var id = $('request-id').value.trim();
  var answer = await publish(9021, [['h', id]], '');
  $('request-id').value = '';
  log(answer.message || 'join request sent', 'good');
  await loadGroups();
}
async function openGroup(id) {
  var events = await query({ kinds: [39000, 39001, 39002], '#d': [id] });
  var meta = byD(events, 39000).get(id), admins = byD(events, 39001).get(id), members = byD(events, 39002).get(id);
  state.group = { id: id, meta: meta, admins: admins, members: members };
  $('group-card').hidden = false;
  $('group-title').textContent = (meta && tagValue(meta, 'name')) || id;
  $('group-about').textContent = ((meta && tagValue(meta, 'about')) || '') + '  (id ' + id + ')';
  var flags = $('group-flags'); flags.textContent = '';
  flagsOf(meta).forEach(function (f) { flags.appendChild(el('span', f, 'tag')); });
  var isAdmin = rolesOf(admins, state.me).indexOf('admin') >= 0;
  var rows = $('member-rows'); rows.textContent = '';
  (members ? tagValues(members, 'p') : []).forEach(function (pk) {
    var row = el('tr');
    cell(row, el('span', pk === state.me ? short(pk) + ' (you)' : short(pk), 'mono'));
    cell(row, rolesOf(admins, pk).join(', '));
    if (isAdmin && pk !== state.me) {
      var remove = el('button', 'Remove'); remove.type = 'button';
      remove.addEventListener('click', action(function () { return moderate(9001, pk, []); }));
      cell(row, remove);
    } else cell(row, '');
    rows.appendChild(row);
  });
  $('admin-tools').hidden = !isAdmin;
  if (isAdmin) {
    $('edit-name').value = (meta && tagValue(meta, 'name')) || '';
    $('edit-about').value = (meta && tagValue(meta, 'about')) || '';
    ['private', 'restricted', 'closed', 'hidden'].forEach(function (f) { $('flag-' + f).checked = flagsOf(meta).indexOf(f) >= 0; });
    await loadPending(id);
  }
}
async function loadPending(id) {
  var asks = await query({ kinds: [9021], '#h': [id] });
  var rows = $('pending-rows'); rows.textContent = '';
  if (asks.length === 0) { var r = el('tr'); var td = cell(r, 'No pending requests.'); td.colSpan = 4; rows.appendChild(r); return; }
  asks.forEach(function (ask) {
    var row = el('tr');
    cell(row, el('span', short(ask.pubkey), 'mono'));
    cell(row, when(ask.created_at));
    cell(row, ask.content);
    var both = el('span');
    var yes = el('button', 'Accept'); yes.type = 'button';
    yes.addEventListener('click', action(function () { return moderate(9000, ask.pubkey, []); }));
    var no = el('button', 'Decline'); no.type = 'button';
    no.addEventListener('click', action(function () { return moderate(9001, ask.pubkey, []); }));
    both.appendChild(yes); both.appendChild(document.createTextNode(' ')); both.appendChild(no);
    cell(row, both);
    rows.appendChild(row);
  });
}
async function moderate(kind, pk, roles) {
  var id = state.group.id;
  await publish(kind, [['h', id], ['p', pk].concat(roles)], '');
  await openGroup(id);
}
async function addMember() {
  var pk = pubkeyHex($('add-key').value);
  await moderate(9000, pk, $('add-admin').checked ? ['admin'] : []);
  $('add-key').value = ''; $('add-admin').checked = false;
}
async function editMetadata() {
  var id = state.group.id;
  var tags = [['h', id]];
  var name = $('edit-name').value.trim(), about = $('edit-about').value.trim();
  if (name) tags.push(['name', name]);
  if (about) tags.push(['about', about]);
  ['private', 'restricted', 'closed', 'hidden'].forEach(function (f) { if ($('flag-' + f).checked) tags.push([f]); });
  await publish(9002, tags, '');
  await loadGroups();
  await openGroup(id);
}
async function leave() {
  var id = state.group.id;
  await publish(9022, [['h', id]], '');
  $('group-card').hidden = true;
  state.group = null;
  await loadGroups();
}

// ------------------------------------------------------------------------- mail
async function loadMail() {
  var mail = await query({ kinds: [1059, 4410, 4411], '#p': [state.me] });
  state.counts.mail = mail.length;
  counted();
  var counts = {};
  mail.forEach(function (e) { counts[e.kind] = (counts[e.kind] || 0) + 1; });
  $('mail-summary').textContent = mail.length === 0 ? 'Your mailbox is empty.' :
    Object.keys(counts).map(function (k) { return counts[k] + ' ' + (KIND_NAMES[k] || 'kind ' + k) + (counts[k] === 1 ? '' : 's'); }).join(', ');
  var rows = $('mail-rows'); rows.textContent = '';
  mail.forEach(function (e) {
    var row = el('tr');
    cell(row, KIND_NAMES[e.kind] || String(e.kind));
    cell(row, el('span', e.kind === 1059 ? 'sealed sender' : short(e.pubkey), 'mono'));
    cell(row, when(e.created_at));
    rows.appendChild(row);
  });
}

// ------------------------------------------------------------------------ render
function gateControls() {
  $('open-token').disabled = state.busy;
  const held = !!state.signer;
  $('key-form').hidden = held;
  $('signin').hidden = held;
  $('extension-choice').hidden = held || !window.nostr;
  $('reconnect').hidden = !held || state.member;
  if (!$('reconnect').hidden || $('nsec').value) $('returning').open = true;
  $('signout').hidden = !held;
  for (const button of document.querySelectorAll('#invited-card button')) button.disabled = state.busy;
}
function render() {
  $('whoami').textContent = state.me ? 'Signed in as ' + short(state.me) +
    (state.member ? ', enrolled.' : '. Redeem an invite to enroll this key.') :
    (state.busy ? 'Signing in…' : '');
  var npub = state.me ? npubOf(state.me) : null;
  $('persona-npub').hidden = !npub;
  $('persona-npub').textContent = npub ? npub.slice(0, 12) + '…' + npub.slice(-6) : 'not signed in';
  $('workspace').hidden = !state.member;
  var hostedInside = !isExternalRelay() && !(state.link && !forThisRelay(state.link)) &&
    !!(account.me && account.me.authenticated === true && account.me.user);
  $('admission').hidden = state.member || hostedInside;
  const loaded = !!(state.link && usableHere(state.link) && !state.link.spent);
  $('open-token').required = !loaded;
  $('open-token').placeholder = loaded ? 'Invite loaded · paste another to replace it' : 'Paste your invite link or code';
  $('open-invite').textContent = loaded ? 'Redeem this invite' : 'Redeem in this browser';
  $('local-pair').hidden = !state.member;
  ['groups-card', 'mailbox-card'].forEach(function (id) { $(id).hidden = !state.member; });
  gateControls();
  if (!state.member) { $('group-card').hidden = true; state.counts = { groups: null, mail: null }; counted(); }
  renderLink();
  viewerOffer();
}

// ---------------------------------------------------------- hosted account
// A relay with the signup gateway beside it (gateway/ in nostr-relay-deploy) answers
// GET /api/me with {enabled: true, …}. Any other answer, or none at all, is a relay with
// no gateway: the account card and workspace stay hidden and the tabs stay as they were.
// Signed out, its sign-in takes the place of the request-access link. Signed in, the
// Dashboard is a workspace: a rail with the account, its rooms, who writes in the room in
// view and a drawer that connects an agent (the Hosted MCP address for ChatGPT and Claude
// Desktop, one-click CLI invites for coding agents), beside that room's conversation and a
// composer. Its reads and writes are same-origin fetches with X-Crosswire-Requested-With,
// never a form submission, and everything a room says is written into the page as text
// (textContent), never markup. Where a gateway answers, the Org viewer leaves the tabs: it
// signs in to a relay with a raw key, which a hosted account never needs, and a link under
// the Relay tab leads to it for whoever runs a relay of their own.
// inviteFor: the account key and room the invite on screen was minted for. The invite is a bearer
// secret with that room's keys: it is cleared from the page once another room or account is in
// view, or nobody is signed in. A pasted invite not yet redeemed is one too: it leaves the join
// field when the account does. mintSeq names the mint the page still wants, and minting is its
// request: signing out, or another account coming into view, moves mintSeq on and aborts the
// request, so a mint that answers afterwards puts nothing on the page. who: the account key in view.
// What the account may do in each room is the gateway's to say, and the page only repeats it:
// GET /api/me names, per room, keeper (true where this account made the room, so it owns it and
// decides who is in it), else a role (read-write, read-only or write-only: nostr-mailbox's
// three). The page says Owner for the first: the rail and the room's header show a badge,
// and Manage opens a drawer on GET /api/rooms/<room>/access: the account's own access, the
// roster, and for the owner the invites not yet redeemed and the requests to join. A room the
// gateway says none of this about (a gateway from before roles) gets no badge: nothing is guessed.
// The gateway also names each room's epoch, the generation of its keys. Changing keys is the
// gateway's work, done as members come and go, and the page shows none of it.
var account = { me: null, room: null, routed: false, inviteFor: null, mintSeq: 0, minting: null, who: null };
var ROLES = ['read-write', 'read-only', 'write-only'];
var ACL_LABELS = { owner: 'Owner', 'read-write': 'Read & write', 'read-only': 'Read-only', 'write-only': 'Write-only' };
var ACL_ABOUT = {
  owner: 'You own this room. You decide who is in it, what each member can do, and who gets an invite.',
  'read-write': 'You can read and post in this room. Its owner decides who is in it and what each member can do.',
  'read-only': 'The owner has asked you to read only. The relay accepts posts from members with the room key.',
  'write-only': 'Use the CLI to send sealed mail to the owner. This role receives no new room keys.' };
var KIND_ABOUT = {
  email: 'The gateway checks the signed-in email. The link is still a secret and also works as a CLI invite. Send it only to the intended recipient.',
  bearer: 'Anyone who holds this link can join, once: it can be forwarded until it is redeemed. ' +
    'Send it only over a channel you trust, or lock the invite to an email instead.' };
var HISTORIES = ['from-now', 'all'];
var HISTORY_ABOUT = {
  'from-now': 'They can read messages sent from the time you create this invite.',
  all: 'They will also see earlier messages in this room.' };
var HISTORY_SAID = { 'from-now': 'new messages only', all: 'includes past messages' };
var NO_HISTORY = 'Write-only members send sealed mail with the CLI. Choose a bearer link for this role.';
var REVOKE_ABOUT = 'They lose access to future messages immediately.';
// manage: whether the drawer is open, the account and room it shows (key), the access answer
// drawn (data), and the read the page still wants (seq): one that a newer read, another room or
// a sign-out overtook is dropped. kind: the invite the form makes, locked to an email or a bearer
// link, and inviting while one is being made. The drawer belongs to the room it was opened on:
// it closes, and the invite it made leaves the page like the Connect drawer's, once the account
// or the room changes.
var manage = { open: false, key: null, data: null, seq: 0, kind: 'email', inviting: false };
function accountStatus(text, cls) { var p = $('account-status'); p.textContent = text; p.className = 'note' + (cls ? ' ' + cls : ''); }
// ------------------------------------------------------ the gateway, from this page
// Every call to the gateway goes through gatewayFetch, under BASE (core.js). On the full console
// it is a same-origin fetch carrying the gateway's own cookie. On the hosted page (HOSTED: a company
// origin, whose root and whose one browser session are its Console's) no cookie goes to the
// gateway: the page asks the Console at PRINCIPAL_URL for a principal, a short-lived JWT for
// `<origin><BASE>` that lives in `principal` below and nowhere else (never in storage), and sends
// it as a bearer. A principal the gateway refuses (401 principal_invalid: expired, say) is asked
// for again once and the request repeated. The Console answers its POST with {token}, or 401
// (optionally {login_url}) when nobody is signed in to it, or 403 when the person signed in there
// may not open this workspace; gateway/README.md states the contract.
var principal = { token: null, expires: 0, asking: null };
function principalExpiry(token) {
  try {
    var part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    var claims = JSON.parse(atob(part + '='.repeat((4 - part.length % 4) % 4)));
    return typeof claims.exp === 'number' ? claims.exp : 0;
  } catch (err) {
    return 0;               // unreadable here: used once, and asked for again when the gateway refuses it
  }
}
function consoleSignedOut(said) {
  var err = new Error('Sign in to this workspace’s console first.');
  err.code = 'console_signed_out';
  err.loginUrl = samePath(said && said.login_url, '/');
  return err;
}
function consoleRefused(said) {
  var err = new Error((said && typeof said.message === 'string' && said.message) ||
    'The account signed in to this workspace may not open Crosswire here.');
  err.code = 'console_refused';
  err.loginUrl = samePath(said && said.login_url, '/');
  return err;
}
async function askPrincipal() {
  var res = await fetch(PRINCIPAL_URL, { method: 'POST', credentials: 'same-origin', cache: 'no-store',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Crosswire-Requested-With': '1' },
    body: JSON.stringify({ audience: location.origin + BASE }) });
  var said = null;
  try { said = await res.json(); } catch (err) { said = null; }
  if (res.status === 401) throw consoleSignedOut(said);
  if (res.status === 403) throw consoleRefused(said);
  if (!res.ok || !said || typeof said.token !== 'string') {
    throw new Error((said && said.message) || ('The console issued no sign-in for this workspace (HTTP ' + res.status + ').'));
  }
  principal.token = said.token;
  principal.expires = principalExpiry(said.token);
  return said.token;
}
function principalToken(fresh) {
  if (!fresh && principal.token && principal.expires > now()) return Promise.resolve(principal.token);
  if (!principal.asking) principal.asking = askPrincipal().finally(function () { principal.asking = null; });
  return principal.asking;
}
function principalDrop() { principal.token = null; principal.expires = 0; }
async function gatewayFetch(path, init) {
  init = init || {};
  var headers = Object.assign({ 'X-Crosswire-Requested-With': '1' }, init.headers || {});
  if (!HOSTED) return fetch(BASE + path, Object.assign({}, init, { credentials: 'same-origin', headers: headers }));
  for (var attempt = 0; ; attempt++) {
    headers.Authorization = 'Bearer ' + await principalToken(attempt > 0);
    var res = await fetch(BASE + path, Object.assign({}, init, { credentials: 'omit', headers: headers }));
    if (res.status !== 401 || attempt > 0) return res;
    var said = null;
    try { said = await res.clone().json(); } catch (err) { said = null; }
    if (!said || said.error !== 'principal_invalid') return res;
  }
}

// What the hosted page shows in place of the account when there is none to show, as `gate` on the
// account answer it makes up itself: 'signed-out' (nobody is signed in to the Console: one action,
// its sign-in, which brings the person back here), 'refused' (the Console or the gateway said this
// person may not open this workspace: their words, and a sign-in as someone else) or 'unavailable'
// (an answer that is neither: what went wrong, and Try again). Never a bare 401, never a sign-in
// that would only come back to the same refusal.
function hostedGate(gate, message, loginUrl) {
  return { enabled: true, authenticated: false, principal: true, login_url: loginUrl || '/', gate: gate,
           message: message || '' };
}
async function accountProbe() {
  var me = null;
  try {
    var res = await gatewayFetch('/api/me', { headers: { Accept: 'application/json' } });
    if (res.ok) me = await res.json();
    else if (HOSTED) me = await hostedRefusal(res);
  } catch (err) {
    if (!HOSTED) me = null;              // nothing answers /api/me here: no gateway, nothing to show
    else if (err && err.code === 'console_signed_out') {
      principalDrop();
      me = hostedGate('signed-out', '', err.loginUrl);
    } else if (err && err.code === 'console_refused') {
      principalDrop();
      me = hostedGate('refused', err.message, err.loginUrl);
    } else {
      me = hostedGate('unavailable', err && err.message ? err.message : String(err));
    }
  }
  if (HOSTED && me && me.enabled === true && me.authenticated !== true && !me.gate) me.gate = 'signed-out';
  account.me = me && me.enabled === true ? me : null;
  renderAccount();
  if (HOSTED) return;
  // With a gateway the Org viewer leaves the tabs, so a console that lands on it opens the
  // Relay tab instead, unless the address names a tab.
  var explicitTab = PAGES.indexOf(location.hash.slice(1)) >= 0;
  if (!account.routed && account.me && !explicitTab && /^\/?$/.test(location.pathname) && !state.link && !$('viewer').hidden) {
    account.routed = true;
    route('relay');
  }
}
// The hosted page's /api/me refused: the gateway's own words, on the card that stands in for the
// account. 403 is this person (an address its allowlists do not admit, say): a sign-in as someone
// else. Anything else (a principal it still refuses after a fresh one, an outage) is no reason to
// sign in again, which would come back to the same answer: the card says what happened, and Try again.
async function hostedRefusal(res) {
  var said = null;
  try { said = await res.json(); } catch (err) { said = null; }
  var told = said && typeof said.message === 'string' && said.message ? said.message : '';
  if (res.status === 403) return hostedGate('refused', told || 'This account may not open Crosswire here.', '/');
  principalDrop();
  return hostedGate('unavailable', told ? 'Crosswire did not accept this workspace’s sign-in: ' + told
    : 'Crosswire answered HTTP ' + res.status + '.');
}
// The card's words for each gate. The full console keeps its markup's own (its gateway signs in
// with its own provider); the hosted page's sign-in is its Console's, one action that returns here.
var GATE_COPY = {
  'signed-out': { title: 'Sign in to Crosswire', action: 'Sign in with your work account',
    lede: 'Private rooms for you and your agents, inside this workspace. Sign in with the same work account you use here.' },
  refused: { title: 'This account can’t open Crosswire here', action: 'Sign in with another account',
    lede: 'You are signed in to this workspace, but Crosswire does not admit this account.' },
  unavailable: { title: 'Crosswire couldn’t open your rooms', action: 'Sign in',
    lede: 'Crosswire could not confirm your sign-in to this workspace just now.' } };
function accountGate(me) {
  var gate = HOSTED && me && me.authenticated !== true ? GATE_COPY[me.gate] || GATE_COPY['signed-out'] : null;
  if (gate) {
    $('account-card-title').textContent = gate.title;
    $('account-card-lede').textContent = gate.lede;
    $('account-login').textContent = gate.action;
  }
  $('account-card-status').textContent = gate && me.gate !== 'signed-out' ? me.message || '' : '';
  // Unavailable, signing in again would come back to the same answer: Try again takes its place.
  $('account-retry').hidden = !(gate && me.gate === 'unavailable');
  $('account-login').hidden = !!(gate && me.gate === 'unavailable');
  // Signed out, the header offers the sign-in too; refused or unavailable, the card says why instead.
  return !gate || me.gate === 'signed-out';
}
function samePath(url, fallback) {
  return typeof url === 'string' && url.charAt(0) === '/' && url.charAt(1) !== '/' && url.charAt(1) !== '\\' ? url : fallback;
}
function accountRooms(me) {
  return (me && Array.isArray(me.rooms) ? me.rooms : []).filter(function (r) { return r && typeof r.slug === 'string'; });
}
function renderAccount() {
  var me = account.me;
  var external = !HOSTED && isExternalRelay();
  var externalInvite = !HOSTED && !!(state.link && typeof forThisRelay === 'function' && !forThisRelay(state.link));
  var inside = !!(me && me.authenticated === true && me.user);
  var loginHref = me ? samePath(me.login_url, HOSTED ? '/' : '/auth/login') : HOSTED ? '/' : '/auth/login';
  $('account-card').hidden = external || !me || inside;
  var request = $('request-card');
  if (request) request.hidden = external || !!me;      // a gateway's sign-in takes its place
  $('account').hidden = external || externalInvite || !inside;
  $('admission').hidden = state.member || (!external && !externalInvite && inside);
  var offerSignIn = accountGate(me);
  // SIGNUPS=closed at the gateway: the card still signs an existing account in, and says no new one is made.
  $('account-card-closed').hidden = !(me && !inside && me.signups === 'closed');
  $('header-signin').hidden = !me || inside || !offerSignIn;
  $('header-signin').setAttribute('href', loginHref);
  $('header-account').hidden = !inside;
  if (!HOSTED) {                           // the hosted page has no tabs and no Org viewer
    $('tab-relay').textContent = inside ? 'Dashboard' : 'Rooms';
    $('tab-viewer').hidden = !!me;
    $('viewer-hosted').hidden = !inside;
    $('viewer-signin-title').textContent = inside ? 'Inspect a self-hosted relay' : 'Sign in to your relay';
  }
  // A Console principal is signed out at the Console, never here.
  $('account-signout').hidden = !!(me && me.principal === true);
  if (me && !inside) $('account-login').setAttribute('href', loginHref);
  if (!inside) { account.room = null; account.who = null; accountSecretsClear(); connectDrawer(false); manageSync(); liveRoom(); return; }
  var user = me.user;
  if (account.who !== null && account.who !== user.pubkey) accountSecretsClear();
  account.who = user.pubkey;
  var displayName = user.name || user.email || 'Account';
  $('header-account-label').textContent = displayName;
  var who = user.name && user.email ? user.name + ' · ' + user.email : displayName;
  // The hosted page's pill only says who is signed in: its sign-out and account are the Console's.
  $('header-account').setAttribute('title', HOSTED ? 'Signed in as ' + who : who + ' — open Dashboard');
  if (!HOSTED) $('viewer-hosted-who').textContent = user.email || user.name || user.npub;
  $('account-name').textContent = user.name || user.email || 'Signed in';
  $('account-email').textContent = user.name && user.email ? user.email : '';
  $('account-npub').textContent = user.npub;
  $('account-npub').title = user.npub;
  $('account-mcp').textContent = me.mcp_url;
  var rooms = accountRooms(me), slugs = rooms.map(function (r) { return r.slug; });
  var select = $('account-room');
  // The room in view: the one chosen before, while it is still the account's, else the first.
  account.room = slugs.indexOf(account.room) >= 0 ? account.room : slugs.indexOf(select.value) >= 0 ? select.value : slugs[0] || null;
  select.textContent = '';
  rooms.forEach(function (room) {
    var option = el('option', '#' + room.slug);
    option.value = room.slug;
    select.appendChild(option);
  });
  select.value = account.room || '';
  if (account.inviteFor !== null && account.inviteFor !== user.pubkey + '/' + account.room) accountInviteClear();
  drawRoomPills();
  aclShow($('room-acl'), aclOf(roomEntry(account.room)));
  $('room-manage').disabled = !account.room;
  manageSync();
  var q = me.quotas || {};
  var held = q.rooms || { used: rooms.length, limit: rooms.length, remaining: 0 };
  var invites = q.invites_today || { used: 0, limit: 0, remaining: 0 };
  $('account-rooms-note').textContent = held.used + ' of ' + held.limit + ' rooms';
  $('account-create').disabled = held.remaining < 1;
  $('account-quota').textContent = invites.remaining + ' of ' + invites.limit +
    ' CLI invites left today (the count resets at 00:00 UTC; each invite works once).';
  $('account-mint').disabled = invites.remaining < 1 || !rooms.length;
  liveRoom();
}
function roomEntry(slug) { return accountRooms(account.me).find(function (r) { return r.slug === slug; }) || null; }
// What an entry (a room of the account's, an access answer, a member, an invite) may do: 'owner'
// (the gateway's keeper: true), one of the three roles, or '' where the gateway did not say.
function aclOf(entry) {
  if (!entry) return '';
  return entry.keeper === true ? 'owner' : ROLES.indexOf(entry.role) >= 0 ? entry.role : '';
}
function aclBadge(acl) { var badge = el('span', ACL_LABELS[acl], 'acl'); badge.dataset.acl = acl; return badge; }
// A badge already on the page: filled, or out of sight where there is nothing to say.
function aclShow(node, acl) { node.hidden = !acl; node.dataset.acl = acl; node.textContent = acl ? ACL_LABELS[acl] : ''; }
// The rail's rooms: the one in view pressed, each one's message count once it has been read, and
// under its name what the account is there (its owner, or a member with a role).
function drawRoomPills() {
  var pills = $('room-pills');
  pills.textContent = '';
  accountRooms(account.me).forEach(function (room) {
    var pill = el('button', '#' + room.slug), total = live.totals.get(room.slug), acl = aclOf(room);
    pill.type = 'button';
    pill.setAttribute('aria-pressed', String(room.slug === account.room));
    if (typeof total === 'number') {
      var count = el('span', total.toLocaleString(), 'count');
      count.title = total.toLocaleString() + ' message' + (total === 1 ? '' : 's');
      pill.appendChild(count);
    }
    if (acl) {
      var access = el('span', undefined, 'room-acl');
      access.appendChild(aclBadge(acl));
      pill.appendChild(access);
      pill.title = '#' + room.slug + ' · ' + ACL_LABELS[acl];
    }
    pill.addEventListener('click', function () { roomSelect(room.slug); });
    pills.appendChild(pill);
  });
}
// The Connect drawer, from the rail or the room's header: open, or out of the way. One drawer
// at a time: opening it puts Manage away, and Manage does the same to it.
function connectDrawer(open) {
  if (open) manageDrawer(false);
  $('connect-drawer').hidden = !open;
  $('connect-open').setAttribute('aria-expanded', String(open));
  $('room-connect').setAttribute('aria-expanded', String(open));
}
function roomSelect(slug) {
  if (!slug || slug === account.room) return;
  account.room = slug;
  renderAccount();
}
// The minted invite off the page: its text gone from the DOM, not just hidden.
function accountInviteClear() {
  account.inviteFor = null;
  $('account-cli').textContent = '';
  $('account-join').textContent = '';
  $('account-invite').hidden = true;
}
// Every invite off the page as the account leaves it: the minted one, a pasted one not yet
// redeemed, and a mint still on its way (its answer dropped, its request aborted).
function accountSecretsClear() {
  accountInviteClear();
  manageInviteClear();
  $('account-join-token').value = '';
  account.mintSeq += 1;
  if (account.minting) { account.minting.abort(); account.minting = null; }
}
// A refused write as the page throws it: the gateway's own words, and its code for the page to act on.
function accountRefusal(res, data) {
  var err = new Error((data && data.message) || ('The relay answered HTTP ' + res.status + '.'));
  err.code = data && typeof data.error === 'string' ? data.error : '';
  return err;
}
async function accountPost(path, body, signal) {
  var res = await gatewayFetch(path, { method: 'POST', signal: signal,
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
  var data = null;
  try { data = await res.json(); } catch (err) { data = null; }
  if (!res.ok) throw accountRefusal(res, data);
  return data;
}
async function accountDelete(path) {
  var res = await gatewayFetch(path, { method: 'DELETE' });
  var data = null;
  try { data = await res.json(); } catch (err) { data = null; }     // a DELETE may answer with no body at all
  if (!res.ok) throw accountRefusal(res, data);
  return data;
}
// POST /api/invites, for either drawer: the answer, or null once the page let go of this mint
// (signed out, another account in view, or a newer mint asked for) while it was on its way.
async function inviteRequest(body) {
  if (account.minting) account.minting.abort();
  var seq = ++account.mintSeq;
  var ctl = typeof AbortController === 'function' ? new AbortController() : null;
  account.minting = ctl;
  var invite;
  try {
    invite = await accountPost('/api/invites', body, ctl ? ctl.signal : undefined);
  } catch (err) {
    if (seq !== account.mintSeq) return null;   // the page let go of this mint: nothing to say
    throw err;
  } finally {
    if (account.minting === ctl) account.minting = null;
  }
  return seq === account.mintSeq ? invite : null;
}
async function accountMint() {
  var room = $('account-room').value;
  if (!room) throw new Error('Choose a room first.');
  connectDrawer(true);
  accountStatus('Minting a single-use invite for #' + room + '…');
  accountInviteClear();
  var minter = account.me && account.me.user ? account.me.user.pubkey : '';
  var invite = await inviteRequest({ room: room });
  if (!invite) return;                        // signed out, or another account came into view, meanwhile
  var shown = account.me && account.me.user ? account.me.user.pubkey + '/' + account.room : null;
  if (shown !== minter + '/' + invite.room) {  // another room or account came into view meanwhile
    accountStatus('The invite for #' + invite.room + ' is not shown: another room came into view while it was minted.');
    await accountProbe();
    return;
  }
  $('account-cli').textContent = invite.cli_command;
  $('account-join').textContent = invite.join_url;
  $('account-invite').hidden = false;
  account.inviteFor = minter + '/' + invite.room;
  accountStatus('Invite for #' + invite.room + ' minted. Run the command on the agent’s machine; it works once and expires in ' +
    Math.round(invite.expires_in_s / 86400) + ' days.', 'good');
  await accountProbe();
}
async function accountCreateRoom() {
  var slug = $('account-new-room').value.trim().replace(/^#/, '');
  if (!slug) throw new Error('Name the room.');
  accountStatus('Creating #' + slug + '…');
  var made = await accountPost('/api/rooms', { slug: slug });
  $('account-new-room').value = '';
  $('account-room').value = account.room = made.room.slug;
  await accountProbe();
  accountStatus('Room #' + made.room.slug + ' is ready.', 'good');
}
async function accountJoinRoom() {
  var token = $('account-join-token').value.trim();
  if (!token) throw new Error('Paste a room invite link or nm1_ token.');
  accountStatus('Joining room…');
  var joined = await accountPost('/api/rooms/join', { token: token });
  $('account-join-token').value = '';
  $('account-room').value = account.room = joined.room.slug;
  await accountProbe();
  accountStatus('Joined #' + joined.room.slug + '.', 'good');
}
async function accountSignOut() {
  // Every invite leaves the page before the sign-out is asked for: a mint that answers while it
  // is under way, while account.me still names this account, puts nothing back.
  accountSecretsClear();
  if (HOSTED) throw new Error('Sign out at this workspace’s console.');
  var res = await gatewayFetch('/auth/logout', { method: 'POST', redirect: 'manual' });
  if (!(res.ok || res.type === 'opaqueredirect')) throw new Error('Sign-out failed (HTTP ' + res.status + ').');
  accountSecretsClear();
  accountStatus('');
  await accountProbe();
}
function accountAction(fn) {
  return action(async function () {
    try { await fn(); } catch (err) { accountStatus(err && err.message ? err.message : String(err), 'bad'); throw err; }
  });
}

// --------------------------------------------------------- the Manage drawer
// GET /api/rooms/<room>/access answers {room, keeper, role, epoch, members, invites, requests}:
// what this account may do there, every member as {pubkey, npub, name, email, role, keeper,
// confirmed} (the account's own row is the one with its key; a name and an email only where the
// gateway gives them; confirmed false and no role for a key the owner has not admitted), and
// for the owner the invites not yet redeemed ({id, target_email, role,
// history, expires_at}; no target_email is a bearer link) and the requests to join ({id,
// pubkey, npub, name, email, reason}). The owner's changes are single requests, each followed
// by a fresh read of the account and the room, so the page shows what the gateway holds and
// never what it hoped for:
//   POST   /api/rooms/<room>/members/role           {pubkey, role}   a member's role, or a request approved
//   DELETE /api/rooms/<room>/members/<pubkey>                        a member revoked: the gateway changes the room's keys
//   POST   /api/invites                             {room, role[, history][, target_email]}
//   DELETE /api/rooms/<room>/invites/<id>                            an invite cancelled
//   POST   /api/rooms/<room>/requests/<id>/decline  {}               a request declined
// An invite's history (from-now or all) is which of the room's keys a reader is given, which the
// page says as the messages they will see; a write-only invite gives none, so it is sent
// without one. target_email is the one address the gateway redeems the invite for; without it
// the link is a bearer's. The gateway decides who may do any of it; the page offers the owner's
// controls only where the answer says keeper. Names, emails and keys are other people's text:
// written as text, never markup.
function manageStatus(text, cls) { var p = $('manage-status'); p.textContent = text; p.className = 'note' + (cls ? ' ' + cls : ''); }
function manageAction(fn) {
  return action(async function () {
    try { await fn(); } catch (err) { manageStatus(err && err.message ? err.message : String(err), 'bad'); throw err; }
  });
}
// The invite the drawer made off the page: its text gone from the DOM, not just hidden.
function manageInviteClear() {
  $('manage-invite-cli').textContent = '';
  $('manage-invite-link').textContent = '';
  $('manage-invite-made-note').textContent = '';
  $('manage-invite-cli-row').hidden = true;
  $('manage-invite-link-row').hidden = true;
  $('manage-invite-made').hidden = true;
}
// The drawer is about the account and room it was opened on: once either changes (another room
// picked, made or joined, another account, a sign-out), it closes, and what it showed and the
// invite it made are dropped. Opened again, it reads the room now in view.
function manageSync() {
  var inside = !!(account.me && account.me.authenticated === true && account.me.user);
  var key = inside && account.room ? account.me.user.pubkey + '/' + account.room : null;
  if (key === manage.key) {
    if (!manage.data) manageDraw();                     // not read yet: the account's own list says what it may do
    return;
  }
  manage.key = key;
  manage.seq++;                                         // a read still in flight for the room before is dropped
  manage.data = null;
  manageInviteClear();
  manageStatus('');
  $('manage-invite-email').value = '';
  manageDrawer(false);
  manageDraw();
}
function manageDrawer(open) {
  open = !!open && !!manage.key;
  if (open) connectDrawer(false);
  var opened = open && !manage.open;
  manage.open = open;
  $('manage-drawer').hidden = !open;
  $('room-manage').setAttribute('aria-expanded', String(open));
  if (opened) { manageDraw(); manageAction(manageLoad)(); }
}
async function manageLoad(sync) {
  var slug = account.room;
  if (!slug || !manage.key) return;
  var seq = ++manage.seq;
  manageStatus('Loading the members of #' + slug + '…');
  var url = '/api/rooms/' + encodeURIComponent(slug) + '/access' + (sync === true ? '?sync=1' : '');
  var res = await gatewayFetch(url, { headers: { Accept: 'application/json' } });
  var data = null;
  try { data = await res.json(); } catch (err) { data = null; }     // judged below: by its status, then its shape
  if (seq !== manage.seq) return;
  if (res.status === 401) { await accountProbe(); return; }         // the session ended: the sign-in card again
  if (liveNoMember(res, data)) throw new Error(liveNoAccess(slug));
  if (!res.ok) throw new Error((data && data.message) || ('The room answered HTTP ' + res.status + '.'));
  if (!data || data.room !== slug || !Array.isArray(data.members)) throw new Error('The answer for #' + slug + ' was not its access list.');
  manage.data = data;
  manageStatus('');
  manageDraw();
}
function manageName(p) {
  return typeof p.name === 'string' && p.name ? p.name : typeof p.email === 'string' && p.email ? p.email : liveKey(p.npub, p.pubkey);
}
// Who a row is about: a name, then the email and the key that tell two people of one name apart.
function manageWho(p, mine) {
  var who = el('div', undefined, 'acl-who'), name = manageName(p), key = liveKey(p.npub, p.pubkey);
  who.appendChild(el('strong', mine ? name + ' (you)' : name));
  var more = [typeof p.email === 'string' && p.email !== name ? p.email : '', key !== name ? key : ''].filter(Boolean).join(' · ');
  if (more) who.appendChild(el('span', more));
  who.title = typeof p.npub === 'string' ? p.npub : p.pubkey;
  return who;
}
function manageRolePicker(role, label) {
  var pick = el('select', undefined, 'acl-role'), known = ROLES.indexOf(role) >= 0;
  ROLES.forEach(function (r) { var option = el('option', ACL_LABELS[r]); option.value = r; pick.appendChild(option); });
  if (!known) {                       // a role this page does not know is not shown as one of the three
    var none = el('option', 'Choose a role');
    none.value = '';
    none.disabled = true;
    pick.appendChild(none);
  }
  pick.value = known ? role : '';
  pick.setAttribute('aria-label', label);
  return pick;
}
// A member. The owner picks every other member's role and may revoke them; anyone else reads the roster.
function manageMember(m, owner) {
  var li = el('li', undefined, 'acl-row'), acl = aclOf(m), name = manageName(m);
  var mine = !!(account.me && account.me.user) && m.pubkey === account.me.user.pubkey;
  li.dataset.mine = String(mine);
  li.dataset.owner = String(m.keeper === true);
  var who = manageWho(m, mine);
  // A key the relay seated that the owner never admitted (a CLI that redeemed an invite past the
  // gateway): it has no role until the owner gives it one, and the row says so.
  if (m.confirmed === false) {
    li.dataset.unconfirmed = 'true';
    who.appendChild(el('span', owner ? 'Not approved yet. Pick a role to approve this key, or revoke it.'
      : 'Not approved by the room’s owner yet.', 'acl-flag'));
  }
  li.appendChild(who);
  if (!owner || m.keeper === true || mine) {
    if (acl) li.appendChild(aclBadge(acl));
    return li;
  }
  var acts = el('div', undefined, 'acl-acts'), pick = manageRolePicker(m.role, 'Role of ' + name), revoke = el('button', 'Revoke', 'acl-revoke');
  pick.addEventListener('change', manageAction(function () { return manageRole(m, pick.value); }));
  revoke.type = 'button';
  revoke.title = 'Remove ' + name + ' from this room. ' + REVOKE_ABOUT;
  // Revoking is asked for twice: the first click arms the button and says what revoking does,
  // the second revokes, and looking away from it disarms it.
  var asking = 'Revoke ' + name + '? ' + REVOKE_ABOUT + ' Click Confirm revoke to go ahead.';
  revoke.addEventListener('click', manageAction(function () {
    if (revoke.dataset.armed === 'true') return manageRevoke(m);
    revoke.dataset.armed = 'true';
    revoke.textContent = 'Confirm revoke';
    manageStatus(asking);
  }));
  revoke.addEventListener('blur', function () {
    revoke.dataset.armed = 'false';
    revoke.textContent = 'Revoke';
    if ($('manage-status').textContent === asking) manageStatus('');    // the question goes with the armed button
  });
  acts.appendChild(pick);
  acts.appendChild(revoke);
  li.appendChild(acts);
  return li;
}
// An invite not yet redeemed: who it is for, what it gives, and Cancel.
function manageInviteRow(invite) {
  var li = el('li', undefined, 'acl-row'), who = el('div', undefined, 'acl-who'), acts = el('div', undefined, 'acl-acts');
  var email = typeof invite.target_email === 'string' ? invite.target_email : '', acl = aclOf({ role: invite.role });
  who.appendChild(el('strong', email || 'CLI bearer link'));
  who.appendChild(el('span', [email ? 'locked to this email' : 'works once, for whoever holds it',
    HISTORIES.indexOf(invite.history) >= 0 ? HISTORY_SAID[invite.history] : '',
    typeof invite.expires_at === 'number' ? 'expires ' + ORG.localStamp(invite.expires_at) : ''].filter(Boolean).join(' · ')));
  li.appendChild(who);
  if (acl) acts.appendChild(aclBadge(acl));
  var cancel = el('button', 'Cancel', 'acl-cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', manageAction(function () { return manageInviteCancel(invite, email || 'the bearer link'); }));
  acts.appendChild(cancel);
  li.appendChild(acts);
  return li;
}
// Someone asking to join: the owner picks the role they get and approves, or declines.
function manageRequestRow(request) {
  var li = el('li', undefined, 'acl-row'), acts = el('div', undefined, 'acl-acts'), name = manageName(request);
  var pick = manageRolePicker(ROLES.indexOf(request.role) >= 0 ? request.role : 'read-write', 'Role to give ' + name);
  var approve = el('button', 'Approve', 'acl-approve'), decline = el('button', 'Decline', 'acl-decline');
  var who = manageWho(request, false);
  // What the requester wrote to the owner: a stranger's text, shown as the text it is.
  if (typeof request.reason === 'string' && request.reason.trim()) who.appendChild(el('span', '“' + request.reason.trim() + '”', 'acl-reason'));
  li.appendChild(who);
  approve.type = decline.type = 'button';
  approve.addEventListener('click', manageAction(function () { return manageApprove(request, pick.value); }));
  decline.addEventListener('click', manageAction(function () { return manageDecline(request); }));
  acts.appendChild(pick);
  acts.appendChild(approve);
  acts.appendChild(decline);
  li.appendChild(acts);
  return li;
}
function manageId(row) { return !!row && (typeof row.id === 'string' && row.id !== '' || typeof row.id === 'number' && isFinite(row.id)); }
// One list of the drawer: the rows the page can show and their count. Returns what to say
// beside it: that it is empty, and how many rows the page could not show.
function manageList(list, count, given, usable, draw, empty) {
  var rows = given.filter(usable);
  list.textContent = '';
  rows.forEach(function (row) { list.appendChild(draw(row)); });
  count.textContent = manage.data ? String(rows.length) : '';
  var notes = [rows.length ? '' : empty];
  if (rows.length < given.length) notes.push((given.length - rows.length) + ' rows this page cannot show were left out.');
  return notes.filter(Boolean).join(' ');
}
function manageDraw() {
  var data = manage.data, slug = account.room;
  // What the account may do here: the access answer once it is read, the account's own list until then.
  var acl = aclOf(data || roomEntry(slug)), owner = !!data && acl === 'owner';
  $('manage-room').textContent = slug ? '#' + slug : 'your room';
  aclShow($('manage-acl'), acl);
  $('manage-acl-about').textContent = acl ? ACL_ABOUT[acl] : data ? 'This relay did not say what your account can do in #' + slug + '.' : '';
  var listed = manageList($('manage-members'), $('manage-members-count'), data ? data.members : [],
    function (m) { return !!m && typeof m.pubkey === 'string'; }, function (m) { return manageMember(m, owner); },
    data ? 'No one is listed for this room.' : '');
  $('manage-members-note').textContent = [listed, !data ? '' : owner ? 'Pick a role to change what a member can do. Revoking removes a member. ' + REVOKE_ABOUT
    : 'Only the room’s owner can change roles, revoke members and send invites.'].filter(Boolean).join(' ');
  $('manage-invite-block').hidden = !owner;
  $('manage-invites-block').hidden = !owner;
  $('manage-requests-block').hidden = !owner;
  $('manage-invites-note').textContent = manageList($('manage-invites'), $('manage-invites-count'),
    owner && Array.isArray(data.invites) ? data.invites : [], manageId, manageInviteRow, 'No invite is waiting to be redeemed.');
  $('manage-requests-note').textContent = manageList($('manage-requests'), $('manage-requests-count'),
    owner && Array.isArray(data.requests) ? data.requests : [],
    function (r) { return manageId(r) && typeof r.pubkey === 'string'; }, manageRequestRow, 'No one is asking to join.');
}
// After a change the gateway took: the account (the rail's badges, the quotas) and the
// room's access are read again, and only then is the change said to be done.
async function manageReread(slug, said) {
  try {
    await accountProbe();
    if (slug === account.room && manage.open) await manageLoad();
  } catch (err) {
    throw new Error(said + ' The room could not be read again: ' + (err && err.message ? err.message : String(err)));
  }
  if (slug === account.room && manage.key) manageStatus(said, 'good');
}
// One change to the room. A change the gateway refused redraws what it still holds, so a role
// picker goes back to the role that was kept.
async function manageWrite(slug, saying, write, said) {
  manageStatus(saying);
  try { await write(); } catch (err) { if (slug === account.room) manageDraw(); throw err; }
  await manageReread(slug, said);
}
function managePath(slug, rest) { return '/api/rooms/' + encodeURIComponent(slug) + rest; }
async function manageRole(m, role) {
  var slug = account.room, name = manageName(m);
  if (ROLES.indexOf(role) < 0) throw new Error('Choose a role.');
  await manageWrite(slug, 'Making ' + name + ' ' + ACL_LABELS[role] + ' in #' + slug + '…',
    function () { return accountPost(managePath(slug, '/members/role'), { pubkey: m.pubkey, role: role }); },
    name + ' is now ' + ACL_LABELS[role] + ' in #' + slug + '.');
}
async function manageRevoke(m) {
  var slug = account.room, name = manageName(m);
  await manageWrite(slug, 'Revoking ' + name + ' from #' + slug + '…',
    function () { return accountDelete(managePath(slug, '/members/' + encodeURIComponent(m.pubkey))); },
    name + ' was revoked from #' + slug + ' and no longer has access to new messages.');
}
async function manageInviteCancel(invite, name) {
  var slug = account.room;
  await manageWrite(slug, 'Cancelling the invite for ' + name + '…',
    function () { return accountDelete(managePath(slug, '/invites/' + encodeURIComponent(String(invite.id)))); },
    'The gateway has cancelled the invite for ' + name + ' into #' + slug + '.');
}
async function manageApprove(request, role) {
  var slug = account.room, name = manageName(request);
  if (ROLES.indexOf(role) < 0) throw new Error('Choose the role ' + name + ' gets.');
  await manageWrite(slug, 'Approving ' + name + ' as ' + ACL_LABELS[role] + '…',
    function () { return accountPost(managePath(slug, '/members/role'), { pubkey: request.pubkey, role: role }); },
    name + ' was approved into #' + slug + ' as ' + ACL_LABELS[role] + '.');
}
async function manageDecline(request) {
  var slug = account.room, name = manageName(request);
  await manageWrite(slug, 'Declining ' + name + '…',
    function () { return accountPost(managePath(slug, '/requests/' + encodeURIComponent(String(request.id)) + '/decline'), {}); },
    name + '’s request to join #' + slug + ' was declined.');
}
// The invite form's two kinds. The email field is asked for only where the invite is locked to one.
function manageKind(kind) {
  manage.kind = kind;
  $('manage-kind-email').setAttribute('aria-pressed', String(kind === 'email'));
  $('manage-kind-bearer').setAttribute('aria-pressed', String(kind === 'bearer'));
  $('manage-kind-note').textContent = KIND_ABOUT[kind];
  $('manage-email-field').hidden = kind !== 'email';
  $('manage-invite-email').required = kind === 'email';
  $('manage-invite-create').textContent = kind === 'email' ? 'Create email invite' : 'Mint bearer link';
}
// The history an invite gives is the messages a reader will see: a write-only invite reads
// none, so the picker is put away for it and no history is sent.
function manageHistory() {
  var history = $('manage-invite-history').value, writeOnly = $('manage-invite-role').value === 'write-only';
  $('manage-history-field').hidden = writeOnly;
  $('manage-history-note').textContent = writeOnly ? NO_HISTORY : HISTORIES.indexOf(history) >= 0 ? HISTORY_ABOUT[history] : '';
}
async function manageInvite() {
  var slug = account.room, asked = manage.key, kind = manage.kind;
  var role = $('manage-invite-role').value, history = $('manage-invite-history').value, email = $('manage-invite-email').value.trim();
  if (!slug || !asked) throw new Error('Choose a room first.');
  if (ROLES.indexOf(role) < 0) throw new Error('Choose the role the invite gives.');
  var reads = role !== 'write-only';
  if (reads && HISTORIES.indexOf(history) < 0) throw new Error('Choose whether the invite includes past messages.');
  if (kind === 'email' && !email) throw new Error('Enter the email address the invite is locked to.');
  if (manage.inviting) return;                // one invite at a time: a second click makes no second invite
  var body = { room: slug, role: role };
  if (reads) body.history = history;
  if (kind === 'email') body.target_email = email;
  manageInviteClear();
  manageStatus(kind === 'email' ? 'Creating an invite for ' + email + ' into #' + slug + '…' : 'Minting a single-use bearer link into #' + slug + '…');
  manage.inviting = true;
  $('manage-invite-create').disabled = true;
  var invite;
  try {
    invite = await inviteRequest(body);
  } finally {
    manage.inviting = false;
    $('manage-invite-create').disabled = false;
  }
  if (!invite) return;                        // signed out, or another account came into view, meanwhile
  if (manage.key !== asked) {                 // another room came into view meanwhile
    manageStatus('The invite for #' + slug + ' is not shown: another room came into view while it was made.');
    await accountProbe();
    return;
  }
  if (invite.room !== slug) throw new Error('The answer was not an invite for #' + slug + '.');
  // What is handed over. A bearer link is for an agent's machine, so it comes as the command that
  // redeems it and as the link. An invite locked to an email is redeemed by that account signed
  // in here, so it comes as the link alone: the command would redeem it past the sign-in.
  var cli = kind === 'bearer' && typeof invite.cli_command === 'string' ? invite.cli_command : '';
  var link = typeof invite.join_url === 'string' ? invite.join_url : '';
  if (!cli && !link) throw new Error('The relay answered without a link for this invite.');
  $('manage-invite-cli').textContent = cli;
  $('manage-invite-cli-row').hidden = !cli;
  $('manage-invite-link').textContent = link;
  $('manage-invite-link-row').hidden = !link;
  $('manage-invite-made-note').textContent = kind === 'email'
    ? 'Invite for ' + email + ' into #' + slug + ' as ' + ACL_LABELS[role] + '. Send them this link. They sign in here with that email and ' +
      'paste it under Rooms to join.'
    : 'Bearer link into #' + slug + ' as ' + ACL_LABELS[role] + '. Anyone who holds it can join, once: it can be forwarded until it is redeemed.';
  $('manage-invite-made').hidden = false;
  $('manage-invite-email').value = '';
  await manageReread(slug, kind === 'email' ? 'Invite for ' + email + ' created.' : 'Bearer link minted. It works once.');
}

// ------------------------------------------------------------ the live room
// The room in view is read from GET /api/rooms/<room>/messages as it comes into view, then
// followed on GET /api/rooms/<room>/stream, a text/event-stream whose 'snapshot' events carry
// that same answer each time it changes. The stream is read with fetch, not EventSource: the
// gateway admits a read only with X-Crosswire-Requested-With, which an EventSource cannot
// send. Where the stream cannot be followed (no stream on this gateway, a browser without
// readable bodies or AbortController, a refusal) or it ends, the room is read every
// LIVE_REFRESH_MS instead, and a read that succeeds opens the stream again unless it was
// refused for good. The room is read only while the Dashboard is open and the page visible:
// switching rooms, leaving the tab, hiding or leaving the page and signing out abort the
// stream. A read that a newer one or another room overtook is dropped. The gateway reads
// only a room this session keeps. Where the gateway answers 403 not_a_member (a read, the
// stream, its `error` event or a post), the relay no longer lets this account into the room:
// its owner removed it. Asking again would get the same answer, so the room in view (live.shut)
// is neither streamed nor read on a timer, Send is put away and the page says so in its own
// words, until Refresh asks again or another room or account comes into view. What the page
// already shows stays.
var LIVE_REFRESH_MS = 15000;          // the console API's fallback polling interval
var LIVE_LIMIT = 50;                  // newest messages shown: nostr-mailbox's largest page
var MESSAGE_MAX_BYTES = 8192;         // the gateway's cap on one body, in UTF-8 bytes
var URGENCY_LEVELS = ['fyi', 'action', 'blocker'];
var TICK = '\x60', FENCE = TICK + TICK + TICK;   // Markdown's code marks, written so this literal holds them
var live = { room: null, data: null, drawn: '', timer: null, busy: false, seq: 0, replyTo: null, requestId: null, sending: false,
             stream: null, streamless: '', shut: '', totals: new Map(), stick: false };
function liveNoMember(res, data) { return res.status === 403 && !!data && data.error === 'not_a_member'; }
function liveNoAccess(slug) {
  return 'You no longer have access to #' + slug + '. Its owner removed you, or has not approved you yet.';
}
// The relay no longer lets this account into the room in view: stop following it, and say so.
function liveShut(slug) {
  if (slug !== live.room) return;
  live.shut = slug;
  liveStreamStop();
  clearTimeout(live.timer);
  live.timer = null;
  liveState('closed', 'No access');
  roomStatus(liveNoAccess(slug) + ' New messages will not appear here. Refresh checks again.', 'bad');
  liveComposer();
}
function liveOn() {
  return !!(account.room && account.me && account.me.authenticated === true && !$('relay').hidden &&
            document.visibilityState !== 'hidden');
}
// The room's indicator, and Refresh beside it. Refresh reads a room that nothing is following;
// while the event stream is open the room redraws itself as it changes, so the button is put away.
function liveState(state, text, streaming) {
  $('room-live').dataset.state = state;
  $('room-live-text').textContent = text;
  $('room-refresh').hidden = streaming === true;
}
function roomStatus(text, cls) { var p = $('room-status'); p.textContent = text; p.className = 'note' + (cls ? ' ' + cls : ''); }
function roomAction(fn) {
  return action(async function () {
    try { await fn(); } catch (err) { roomStatus(err && err.message ? err.message : String(err), 'bad'); throw err; }
  });
}
// The account's room changed (signed in, switched, made, or signed out): show it, and read it.
function liveRoom() {
  if (live.room === account.room) {
    if (!live.timer && !live.busy && !live.stream) liveWake();
    return;
  }
  liveStreamStop();
  live.room = account.room;
  live.shut = '';
  live.data = null;
  live.drawn = '';
  live.stick = true;                  // a room opens at its newest message
  live.seq++;                         // a read still in flight for the room before is dropped
  live.busy = false;
  liveReply(null);
  roomStatus('');
  liveComposer();
  liveDraw();
  liveState('closed', live.room ? 'Not loaded yet' : 'No room');
  liveWake();
}
// Read now if the room is in view and not already followed; otherwise stop until it is.
function liveWake() {
  clearTimeout(live.timer);
  live.timer = null;
  if (!liveOn()) { liveStreamStop(); return; }
  if (!live.stream && live.shut !== live.room) liveTick();
}
async function liveTick() {
  clearTimeout(live.timer);
  live.timer = null;
  var read = false;
  try { await liveLoad(); read = true; } catch (err) { liveState('closed', 'Not refreshed: ' + (err && err.message ? err.message : String(err))); }
  liveNext(read);
}
// After a read: follow the room on its stream where the page can, else read it again in LIVE_REFRESH_MS.
function liveNext(read) {
  clearTimeout(live.timer);
  live.timer = null;
  if (!liveOn() || live.stream || live.shut === live.room) return;
  if (read && live.data && live.data.room === live.room && liveStreamable()) { liveFollow(live.room); return; }
  live.timer = setTimeout(liveTick, LIVE_REFRESH_MS);
}
// Refresh: the room read now. A room the page stopped following for want of access is asked again
// only here, and once it answers it is followed again like any other.
async function liveRefresh() {
  var shut = !!live.room && live.shut === live.room;
  await liveLoad();
  if (shut && live.shut !== live.room) liveNext(true);
}
async function liveLoad() {
  var slug = live.room;
  if (!slug) return;
  var seq = ++live.seq;
  live.busy = true;
  if (!live.stream) liveState('connecting', live.data ? 'Refreshing…' : 'Opening #' + slug + '…');
  try {
    var res = await gatewayFetch('/api/rooms/' + encodeURIComponent(slug) + '/messages?limit=' + LIVE_LIMIT,
      { headers: { Accept: 'application/json' } });
    var data = null;
    try { data = await res.json(); } catch (err) { data = null; }
    if (seq !== live.seq || slug !== live.room) return;
    if (res.status === 401) { await accountProbe(); return; }     // the session ended: the sign-in card again
    if (liveNoMember(res, data)) { liveShut(slug); return; }
    if (!res.ok) throw new Error((data && data.message) || ('The room answered HTTP ' + res.status + '.'));
    liveCheck(slug, data);
    if (live.shut === slug) { live.shut = ''; roomStatus(''); liveComposer(); }   // let in again
    liveApply(data);
  } finally {
    if (seq === live.seq) live.busy = false;
  }
}
function liveCheck(slug, data) {
  if (!data || data.room !== slug || !Array.isArray(data.messages)) throw new Error('The answer for #' + slug + ' was not its messages.');
}
// One answer for the room in view, read or streamed: drawn when it says something new.
function liveApply(data) {
  var before = live.totals.get(data.room);
  live.totals.set(data.room, typeof data.total === 'number' ? data.total : data.messages.length);
  if (live.totals.get(data.room) !== before) drawRoomPills();
  live.data = data;
  var drawn = JSON.stringify(data);
  if (drawn !== live.drawn) { live.drawn = drawn; liveDraw(); }
  var at = new Date().toLocaleTimeString();
  liveState('live', live.stream ? 'Live · streaming' : 'Live · updated ' + at, !!live.stream);
  $('room-live').title = 'Last change read at ' + at;
}
function liveStreamable() {
  return !live.streamless && typeof AbortController === 'function' && typeof TextDecoder === 'function';
}
function liveStreamStop() {
  var ctl = live.stream;
  live.stream = null;
  if (ctl) ctl.abort();
}
// A stream that broke its own contract: following it again would only fail the same way.
function liveBroken(message) { var err = new Error(message); err.streamBroken = true; return err; }
// Follow the room in view on its event stream until the stream ends, is refused or is aborted.
async function liveFollow(slug) {
  var ctl = new AbortController(), why = '', forGood = false;
  live.stream = ctl;
  try {
    var res = await gatewayFetch('/api/rooms/' + encodeURIComponent(slug) + '/stream?limit=' + LIVE_LIMIT,
      { headers: { Accept: 'text/event-stream' }, signal: ctl.signal });
    if (live.stream !== ctl) return;
    if (res.status === 401) { live.stream = null; await accountProbe(); return; }
    if (!res.ok) {
      var refusal = null;
      try { refusal = await res.json(); } catch (err) { if (!(err instanceof SyntaxError)) throw err; }
      if (liveNoMember(res, refusal)) { liveShut(slug); return; }
      forGood = res.status < 500;       // 400, 403, 404: asking again gets the same answer; 5xx may pass
      throw new Error((refusal && refusal.message) || ('the gateway answered HTTP ' + res.status));
    }
    var type = res.headers && typeof res.headers.get === 'function' ? String(res.headers.get('Content-Type') || '') : '';
    if (type.indexOf('text/event-stream') !== 0 || !res.body || typeof res.body.getReader !== 'function') {
      throw liveBroken('the answer was ' + (type || 'untyped') + ', not a readable text/event-stream');
    }
    liveState('live', 'Live · streaming', true);
    why = await liveFrames(slug, res.body.getReader());
  } catch (err) {
    if (err && err.name === 'AbortError') return;     // switched rooms, left the tab, hid the page or signed out
    forGood = forGood || (!!err && err.streamBroken === true);
    why = err && err.message ? err.message : String(err);
  } finally {
    if (live.stream === ctl) live.stream = null;
    ctl.abort();                      // whatever ended the read, the connection goes with it
  }
  if (live.stream || slug !== live.room || live.shut === slug) return;
  if (forGood) live.streamless = why;
  console.warn('Crosswire: the live stream for #' + slug + ' stopped (' + why + '); reading the room every ' +
    LIVE_REFRESH_MS / 1000 + ' s ' + (forGood ? 'from now on.' : 'until the stream opens again.'));
  if (live.data) liveState('live', 'Live · reading every ' + LIVE_REFRESH_MS / 1000 + ' s');
  clearTimeout(live.timer);
  live.timer = liveOn() ? setTimeout(liveTick, LIVE_REFRESH_MS) : null;
}
// Read events off the stream until it ends: why it ended, or a throw. ':' lines keep it alive.
async function liveFrames(slug, reader) {
  var decoder = new TextDecoder(), buffer = '';
  for (;;) {
    var chunk = await reader.read();
    if (chunk.done) return 'the gateway ended the stream';
    buffer = (buffer + decoder.decode(chunk.value, { stream: true })).replace(/\r\n/g, '\n');
    for (var cut = buffer.indexOf('\n\n'); cut >= 0; cut = buffer.indexOf('\n\n')) {
      var frame = liveFrame(buffer.slice(0, cut));
      buffer = buffer.slice(cut + 2);
      if (frame.event === 'snapshot') {
        var data;
        try { data = JSON.parse(frame.data); } catch (err) {
          if (err instanceof SyntaxError) throw liveBroken('a snapshot for #' + slug + ' was not JSON (' + err.message + ')');
          throw err;
        }
        if (!data || data.room !== slug || !Array.isArray(data.messages)) throw liveBroken('a snapshot for #' + slug + ' was not its messages');
        if (slug === live.room) liveApply(data);
      } else if (frame.event === 'error') {
        var said = null;
        try { said = JSON.parse(frame.data); } catch (err) { if (!(err instanceof SyntaxError)) throw err; }
        var told = 'the gateway reported ' + ((said && (said.message || said.error)) || 'an error it did not describe');
        // A newer tab took this stream's place: streaming again would only end that one, so this tab reads.
        if (said && said.error === 'stream_replaced') throw liveBroken(told);
        if (said && said.error === 'not_a_member') liveShut(slug);
        return told;
      }
    }
  }
}
// One text/event-stream event: its name and its data lines joined.
function liveFrame(text) {
  var event = 'message', data = [];
  text.split('\n').forEach(function (line) {
    if (!line || line.charAt(0) === ':') return;
    var colon = line.indexOf(':'), field = colon < 0 ? line : line.slice(0, colon), value = colon < 0 ? '' : line.slice(colon + 1);
    if (value.charAt(0) === ' ') value = value.slice(1);
    if (field === 'event') event = value;
    else if (field === 'data') data.push(value);
  });
  return { event: event, data: data.join('\n') };
}
function liveRow(m) {
  return !!m && typeof m.id === 'string' && typeof m.body === 'string' && typeof m.pubkey === 'string' &&
    typeof m.created_at === 'number' && isFinite(m.created_at);
}
function liveKey(npub, pubkey) {
  var n = typeof npub === 'string' ? npub : String(pubkey || '');
  return n.length > 20 ? n.slice(0, 12) + '…' + n.slice(-4) : n;
}
// The machine a message names, where it says anything about the client. A hosted client (the
// web console, an agent on the Hosted MCP) posts through the gateway, so its machine is the
// gateway's own generated pod hostname (signup-gateway-6c8d9f7b5-x2k4q), which names nobody's
// machine. A host named for the gateway is left out, and the seat reads by its harness.
var GATEWAY_HOST = /(^|[^a-z0-9])gateway([^a-z0-9]|$)/i;
function clientMachine(name) { return typeof name === 'string' && name !== '' && !GATEWAY_HOST.test(name); }
// How many messages a seat wrote, as the gateway counts them: message_count, or messages on a
// gateway that names it so. Where it gives neither, no count is said: none is guessed.
function seatCount(s) {
  var n = [s.message_count, s.messages].filter(function (v) { return typeof v === 'number' && isFinite(v) && v >= 0; })[0];
  return n === undefined ? '' : n.toLocaleString() + ' message' + (n === 1 ? '' : 's');
}
function firstLine(m) {
  var line = String(m.subject || m.body).split('\n')[0];
  return line.length > 60 ? line.slice(0, 59) + '…' : line;
}
// Following the room: the newest message is at least partly in view, so a new one scrolls in.
function liveAtBottom(scroller, list) {
  var last = list.lastElementChild;
  if (!last || typeof scroller.scrollHeight !== 'number') return true;
  return scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight <= last.offsetHeight;
}
// The room in order, oldest at the top and newest at the bottom by the composer, as a chat reads.
function liveDraw() {
  var data = live.data, list = $('room-feed'), senders = $('room-senders'), scroller = $('room-scroll'), at = now();
  var stick = live.stick || liveAtBottom(scroller, list);
  list.textContent = '';
  senders.textContent = '';
  if (!data) { $('room-feed-note').textContent = ''; $('room-senders-note').textContent = ''; return; }
  var rows = data.messages.filter(liveRow).sort(function (a, b) { return a.created_at - b.created_at; }), byId = new Map();
  rows.forEach(function (m) { byId.set(m.id, m); });
  rows.forEach(function (m) { list.appendChild(livePost(m, byId)); });
  var seats = (Array.isArray(data.senders) ? data.senders : []).filter(function (s) { return s && typeof s.pubkey === 'string'; });
  seats.forEach(function (s) { senders.appendChild(liveSender(s, at)); });
  $('room-senders-note').textContent = seats.length ? '' : 'No one has posted here yet.';
  var total = typeof data.total === 'number' ? data.total : rows.length;
  var notes = [rows.length ? 'Showing the newest ' + rows.length + ' of ' + total + ' messages in #' + data.room + ', oldest first.'
    : 'No messages in #' + data.room + ' yet. Connect an agent or send the first message below.'];
  if (rows.length < data.messages.length) notes.push((data.messages.length - rows.length) + ' rows this page cannot show were left out.');
  if (data.rejected) notes.push(data.rejected + ' record' + (data.rejected === 1 ? '' : 's') + ' in this room did not decrypt as messages.');
  $('room-feed-note').textContent = notes.join(' ');
  if (stick) scroller.scrollTop = scroller.scrollHeight;
  live.stick = false;
}
function livePost(m, byId) {
  var meta = m.meta && typeof m.meta === 'object' ? m.meta : {};
  var harness = typeof meta.harness === 'string' ? meta.harness : '';
  var li = el('li', undefined, 'post');
  li.dataset.family = ORG.harnessFamily(harness);
  li.dataset.mine = String(m.mine === true);
  var dot = el('span', undefined, 'post-dot');
  dot.setAttribute('aria-hidden', 'true');
  li.appendChild(dot);
  var main = el('div', undefined, 'post-main'), head = el('div', undefined, 'post-head');
  var who = el('strong', m.mine === true ? 'you' : liveKey(m.npub, m.pubkey), 'post-who');
  who.title = typeof m.npub === 'string' ? m.npub : m.pubkey;
  head.appendChild(who);
  head.appendChild(el('span', harness || 'no meta', 'harness'));
  if (clientMachine(meta.machine)) head.appendChild(el('span', meta.machine, 'chip'));
  if (typeof meta.session_id === 'string') {
    var session = el('span', shortSession(meta.session_id), 'chip');
    session.title = 'Session ' + meta.session_id;
    head.appendChild(session);
  }
  var time = el('time', ORG.localStamp(m.created_at));
  time.dateTime = new Date(m.created_at * 1000).toISOString();
  time.title = ORG.utcStamp(m.created_at);
  head.appendChild(time);
  main.appendChild(head);
  // What the post is, said only where it is more than a plain FYI message, and where it goes.
  var route = el('div', undefined, 'post-route'), routed = 0;
  var kind = typeof m.kind === 'string' ? m.kind : 'message';
  if (kind !== 'message') { route.appendChild(el('span', kind, 'kind')); routed++; }
  var urgency = URGENCY_LEVELS.indexOf(m.urgency) >= 0 ? m.urgency : 'fyi';
  if (urgency !== 'fyi') {
    var level = el('span', urgency, 'urgency');
    level.dataset.urgency = urgency;
    route.appendChild(level);
    routed++;
  }
  (Array.isArray(m.to) ? m.to : []).forEach(function (to) { if (typeof to === 'string') { route.appendChild(el('span', '→ ' + to, 'chip')); routed++; } });
  if (typeof m.reply_to === 'string') {
    var parent = byId.get(m.reply_to);
    route.appendChild(el('span', '↩ ' + (parent ? '“' + firstLine(parent) + '”' : m.reply_to.slice(0, 8) + '…'), 'chip'));
    routed++;
  }
  if (routed) main.appendChild(route);
  if (typeof m.subject === 'string' && m.subject) main.appendChild(el('h5', m.subject, 'post-subject'));
  main.appendChild(liveBody(m.body));
  var foot = el('div', undefined, 'post-foot'), reply = el('button', 'Reply');
  reply.type = 'button';
  reply.addEventListener('click', function () { liveReply(m); });
  foot.appendChild(reply);
  foot.appendChild(viewerCopy('Copy ID', m.id));
  main.appendChild(foot);
  li.appendChild(main);
  return li;
}
// A body as text, with Markdown's code marks shown as code: fenced blocks, then inline spans.
function liveBody(text) {
  var body = el('div', undefined, 'post-body');
  body.dataset.open = 'true';
  if (text.indexOf(TICK) < 0) { body.textContent = text; return body; }
  var parts = text.split(FENCE);
  parts.forEach(function (part, i) {
    if (i % 2) {                      // inside a fence: a first line that names a language is not code
      var nl = part.indexOf('\n'), named = nl >= 0 && /^[\w+.#-]*$/.test(part.slice(0, nl).trim());
      var pre = el('pre', undefined, 'post-code');
      pre.appendChild(el('code', (named ? part.slice(nl + 1) : part).replace(/\n$/, '')));
      body.appendChild(pre);
      return;
    }
    if (i > 0) part = part.replace(/^\n/, '');
    if (i < parts.length - 1) part = part.replace(/\n$/, '');
    part.split(new RegExp(TICK + '([^' + TICK + '\\n]+)' + TICK)).forEach(function (bit, j) {
      if (bit) body.appendChild(j % 2 ? el('code', bit) : document.createTextNode(bit));
    });
  });
  return body;
}
// Who writes in the room: a seat by its harness and key, then how many messages it wrote, the
// machines it wrote from, its sessions and when it last wrote. A peer is a button: it addresses
// the next message to its npub.
function liveSender(s, at) {
  var harness = typeof s.harness === 'string' ? s.harness : '', mine = s.mine === true;
  var address = !mine && typeof s.npub === 'string' ? s.npub : '';
  var row = el(address ? 'button' : 'div', undefined, 'sender'), name = el('span', undefined, 'who'), badge = el('span', harness || 'no meta', 'harness');
  row.dataset.family = badge.dataset.family = ORG.harnessFamily(harness);
  name.appendChild(badge);
  name.appendChild(document.createTextNode(' ' + (mine ? 'you' : liveKey(s.npub, s.pubkey))));
  row.appendChild(name);
  var machines = Array.isArray(s.machines) ? s.machines.filter(clientMachine) : [];
  var sessions = Number(s.sessions) || 0;
  row.appendChild(el('span', [seatCount(s), machines.join(', '), sessions ? sessions + ' session' + (sessions === 1 ? '' : 's') : '',
    typeof s.last_at === 'number' ? ORG.ago(s.last_at, at) : ''].filter(Boolean).join(' · '), 'where'));
  row.title = (typeof s.npub === 'string' ? s.npub : s.pubkey) + (address ? ' · address your next message to this seat' : '');
  if (address) {
    row.type = 'button';
    row.addEventListener('click', function () { $('room-to').value = address; liveEdited(); $('room-body').focus(); });
  }
  return row;
}
function liveComposer() {
  var name = live.room ? '#' + live.room : 'your room', size = new TextEncoder().encode($('room-body').value).length;
  $('room-name').textContent = name;
  $('room-body').placeholder = 'Message ' + name + '…';
  $('room-send').disabled = live.sending || !live.room || live.shut === live.room;
  $('room-send').textContent = live.sending ? 'Sending…' : 'Send';
  $('room-compose-note').textContent = size ? size.toLocaleString() + ' of ' + MESSAGE_MAX_BYTES.toLocaleString() + ' bytes (' +
    Math.ceil(100 * size / MESSAGE_MAX_BYTES) + '%) · Ctrl or ⌘ + Enter sends' : 'Ctrl or ⌘ + Enter sends';
}
// A change to what is being written is a new message: a new idempotency key when it is sent.
function liveEdited() { live.requestId = null; liveComposer(); }
function liveReply(m) {
  live.replyTo = m ? m.id : null;
  live.requestId = null;
  $('room-reply-ref').textContent = m ? '“' + firstLine(m) + '”' : '';
  $('room-replying').hidden = !m;
  if (m) $('room-body').focus();
}
function randomHex(bytes) {
  var raw = new Uint8Array(bytes);
  crypto.getRandomValues(raw);
  return Array.from(raw, function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}
async function liveSend() {
  var slug = live.room, text = $('room-body').value, to = $('room-to').value.trim();
  if (!slug) throw new Error('Choose a room first.');
  if (!text.trim()) throw new Error('Write a message first.');
  var size = new TextEncoder().encode(text).length;
  if (size > MESSAGE_MAX_BYTES) {
    throw new Error('The message is ' + size.toLocaleString() + ' bytes, ' + Math.ceil(100 * size / MESSAGE_MAX_BYTES) +
      '% of the ' + MESSAGE_MAX_BYTES.toLocaleString() + '-byte cap. Shorten it, or post a link to where the text is kept.');
  }
  if (live.sending || live.shut === slug) return;
  // The same key until this message lands: a send retried after a lost answer posts it once.
  if (!live.requestId) live.requestId = randomHex(16);
  var body = { body: text, request_id: live.requestId };
  if (to) body.to = to;
  if (live.replyTo) body.reply_to = live.replyTo;
  live.sending = true;
  liveComposer();
  roomStatus('Sending to #' + slug + '…');
  var sent;
  try {
    sent = await accountPost('/api/rooms/' + encodeURIComponent(slug) + '/messages', body);
  } catch (err) {
    if (!(err && err.code === 'not_a_member')) throw err;
    liveShut(slug);                   // what was written stays in the composer
    return;
  } finally {
    live.sending = false;
    liveComposer();
  }
  $('room-body').value = '';
  liveReply(null);
  liveComposer();
  roomStatus(sent && sent.status === 'duplicate' ? 'That message was already sent to #' + slug + '.' : 'Sent to #' + slug + '.', 'good');
  live.stick = true;                  // what you sent scrolls into view
  if (slug === live.room) await liveLoad();
}

// ------------------------------------------------------------- wiring
// The account, room and Manage controls' handlers: boot.js calls this on the full console and
// hosted.js on the hosted page.
function accountWire() {
  $('account-mint').addEventListener('click', accountAction(accountMint));
  $('account-room-form').addEventListener('submit', accountAction(accountCreateRoom));
  $('account-join-room-form').addEventListener('submit', accountAction(accountJoinRoom));
  $('account-signout').addEventListener('click', accountAction(accountSignOut));
  // Try again, on the hosted page's card when Crosswire could not open the account: a fresh
  // principal, then the account read again.
  $('account-retry').addEventListener('click', action(async function () {
    principalDrop();
    $('account-retry').disabled = true;
    try { await accountProbe(); } finally { $('account-retry').disabled = false; }
  }));
  $('account-room').addEventListener('change', function () { roomSelect($('account-room').value); });
  $('room-refresh').addEventListener('click', roomAction(liveRefresh));
  $('room-compose').addEventListener('submit', roomAction(liveSend));
  $('room-body').addEventListener('input', liveEdited);
  $('room-body').addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)) roomAction(liveSend)(ev);
  });
  $('room-to').addEventListener('input', liveEdited);
  $('room-reply-cancel').addEventListener('click', function () { liveReply(null); });
  function connectToggle() { connectDrawer($('connect-drawer').hidden); }
  $('connect-open').addEventListener('click', connectToggle);
  $('room-connect').addEventListener('click', connectToggle);
  $('connect-close').addEventListener('click', function () { connectDrawer(false); });
  $('room-manage').addEventListener('click', function () { manageDrawer(!manage.open); });
  $('manage-close').addEventListener('click', function () { manageDrawer(false); });
  $('manage-reload').addEventListener('click', manageAction(function () { return manageLoad(true); }));
  $('manage-kind-email').addEventListener('click', function () { manageKind('email'); });
  $('manage-kind-bearer').addEventListener('click', function () { manageKind('bearer'); });
  $('manage-invite-history').addEventListener('change', manageHistory);
  $('manage-invite-role').addEventListener('change', manageHistory);
  $('manage-invite-form').addEventListener('submit', manageAction(manageInvite));
  copyButton($('manage-invite-cli-copy'), 'manage-invite-cli');
  copyButton($('manage-invite-link-copy'), 'manage-invite-link');
  // The invite form opens on its safest choices: locked to an email, read and write, from now on.
  $('manage-invite-role').value = 'read-write';
  $('manage-invite-history').value = 'from-now';
  manageKind('email');
  manageHistory();
  document.addEventListener('visibilitychange', liveWake);
  window.addEventListener('pagehide', liveStreamStop);
  copyButton($('account-npub-copy'), 'account-npub');
  copyButton($('account-mcp-copy'), 'account-mcp');
  copyButton($('account-cli-copy'), 'account-cli');
  copyButton($('account-join-copy'), 'account-join');
}

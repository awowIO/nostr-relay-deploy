// Boot: the page's settings, the tab the address names, and every control's handler.
var kept = storage();
if (kept) kept.removeItem(THEME_KEY);
delete document.documentElement.dataset.theme;
$('relay-url').textContent = RELAY_URL;
$('invite-relay').textContent = RELAY_URL;
$('viewer-relay').value = (kept && kept.getItem(VIEWER_RELAY_KEY)) || RELAY_URL;
state.link = takeInviteLink();
// The reading pages name this relay by the address the page is served from.
for (const el of document.querySelectorAll('[data-relay-host]')) el.textContent = location.host;
for (const el of document.querySelectorAll('[data-relay-url]')) el.textContent = RELAY_URL;
for (const el of document.querySelectorAll('[data-relay-join]')) el.textContent = location.origin + '/join/';
// The tabs, each a page of its own.
var PAGES = ['switchboard', 'relay', 'viewer', 'docs', 'architecture', 'managed', 'about'];
// The paths nginx serves the page at besides the root, and the tab each opens: /join and
// /join/, where invite links point, the relay's; /docs, /managed and /about their own.
var PATH_TABS = { join: 'relay', docs: 'docs', managed: 'managed', about: 'about' };
function pathTab() {
  const named = /^\/(join|docs|managed|about)\/?$/.exec(location.pathname);
  return named ? PATH_TABS[named[1]] : null;
}
// The tab an address that names none opens: hydrate.py writes [console] landing into the
// page, 'switchboard', 'relay' or 'viewer'.
function landing() {
  var given = $('page').dataset.landing;
  return PAGES.includes(given) ? given : 'viewer';
}
// Show one tab: the page given (an invite link opens the relay's), else the one the
// address names in its fragment, else the one its path names. `to` is where a link from
// another tab asks the Switchboard to go: { scenario } or { jump }.
function route(page, to) {
  const target = page || location.hash.slice(1).split('&')[0];
  const active = PAGES.includes(target) ? target : pathTab() || landing();
  for (const id of PAGES) $(id).hidden = id !== active;
  for (const link of document.querySelectorAll('[data-tab]')) {
    if (link.dataset.tab === active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  document.documentElement.scrollTop = 0;
  if (active === 'switchboard') switchboardShow(to);
  if (active === 'viewer') viewerResume();
  liveWake();
}
// A link on another tab that names a room on the Switchboard (data-scenario) or a place on
// it (data-jump) opens that tab, then that room or place.
document.addEventListener('click', function (ev) {
  const link = ev.target.closest('a[href="#switchboard"]:is([data-scenario], [data-jump])');
  if (!link) return;
  ev.preventDefault();
  if (location.hash !== '#switchboard') history.pushState(null, '', '#switchboard');
  route('switchboard', { scenario: link.dataset.scenario, jump: link.dataset.jump });
});
// A link that names a part of a reading page (data-jump, that part's id) opens the page its
// href names, then scrolls to the part by hand: the address names tabs, not places on a tab.
document.addEventListener('click', function (ev) {
  const link = ev.target.closest('a[data-jump]:not([href="#switchboard"])');
  if (!link) return;
  ev.preventDefault();
  if (location.hash !== link.hash) history.pushState(null, '', link.hash);
  route(link.hash.slice(1));
  const part = $(link.dataset.jump);
  part.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  if (!part.hasAttribute('tabindex')) part.setAttribute('tabindex', '-1');
  part.focus({ preventScroll: true });
});
window.addEventListener('hashchange', () => {
  const link = takeInviteLink();
  if (link && !state.busy) {
    state.link = link;
    $('open-token').value = '';
    render();
  }
  route(link ? 'relay' : null);
});
route(state.link ? 'relay' : null);
$('open-token').addEventListener('input', () => {
  const given = $('open-token').value.trim();
  state.link = given ? pastedInvite(given) : null;
  render();
});
$('join-topic').addEventListener('click', action(async () => { await joinTopic(); await loadGroups(); }));
copyButton($('topic-copy'), 'topic-keys');
copyButton($('local-copy'), 'local-command');
copyButton($('link-copy'), 'link-command');
copyButton($('invite-copy'), 'invite-code');
copyButton($('invite-link-copy'), 'invite-link');
$('open-form').addEventListener('submit', action(() => enter('claim')));
$('key-form').addEventListener('submit', action(() => enter('import')));
$('signin').addEventListener('click', action(() => enter('extension')));
$('reconnect').addEventListener('click', action(() => enter('resume')));
$('signout').addEventListener('click', signOut);
copyButton($('backup-copy'), 'backup-key');
$('mint').addEventListener('click', action(mint));
$('account-mint').addEventListener('click', accountAction(accountMint));
$('account-room-form').addEventListener('submit', accountAction(accountCreateRoom));
$('account-join-room-form').addEventListener('submit', accountAction(accountJoinRoom));
$('account-signout').addEventListener('click', accountAction(accountSignOut));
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
$('create-form').addEventListener('submit', action(createGroup));
$('request-form').addEventListener('submit', action(requestJoin));
$('add-form').addEventListener('submit', action(addMember));
$('edit-form').addEventListener('submit', action(editMetadata));
$('leave').addEventListener('click', action(leave));
$('mail-refresh').addEventListener('click', action(loadMail));
$('viewer-form').addEventListener('submit', viewerAction(function () { return viewerSignIn('key'); }));
$('viewer-extension').addEventListener('click', viewerAction(function () { return viewerSignIn('extension'); }));
$('viewer-session').addEventListener('click', viewerAction(function () { return viewerSignIn('session'); }));
$('viewer-relay').addEventListener('input', viewerOffer);
$('viewer-import').addEventListener('click', viewerAction(viewerImportRings));
$('viewer-refresh').addEventListener('click', viewerAction(viewerRefresh));
$('viewer-signout').addEventListener('click', viewerSignOut);
$('viewer-npub-copy').addEventListener('click', viewerAction(async function () {
  await navigator.clipboard.writeText(npubOf(viewer.me));
  $('viewer-npub-copy').textContent = 'Copied';
}));
$('viewer-npub-copy').addEventListener('blur', function () { $('viewer-npub-copy').textContent = 'Copy'; });
$('viewer-handoffs').addEventListener('click', function () { viewerFilter('kind', 'handoff'); });
$('viewer-search').addEventListener('input', function () {
  viewer.filter.text = $('viewer-search').value;
  if (viewer.journal) drawFeed(viewer.journal);
});
$('viewer-hide-joins').addEventListener('change', function () { viewer.filter.hideJoins = $('viewer-hide-joins').checked; viewerDraw(); });
$('viewer-order').addEventListener('click', function () { viewer.filter.newestFirst = !viewer.filter.newestFirst; viewerDraw(); });
readInfo().catch(unreachable);
render();
accountProbe();

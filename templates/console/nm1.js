// BEGIN nm1_ token packer
// tests/test_hydrate.py runs this block under Node. It packs what a member's console
// mints, the way nostr-mailbox's cli._encode_invite_token does: 'nm1_' + unpadded
// base64url of the JSON, keys sorted and no
// spaces, of a cf.transport/1 declaration (relay, campaign, operator_pubkeys as npubs,
// campaign_key) and the relay invite 'code'. bech32 (BIP-173) writes and reads the npubs.
var CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
var ROOM = /^[a-z0-9][a-z0-9._-]{0,63}$/;   // nostr-mailbox's campaign slug
var HEX64 = /^[0-9a-f]{64}$/;
function polymod(values) {
  var gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  var chk = 1;
  values.forEach(function (v) {
    var top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (var i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= gen[i];
  });
  return chk;
}
function hrpExpand(hrp) {
  var out = [];
  for (var i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (var j = 0; j < hrp.length; j++) out.push(hrp.charCodeAt(j) & 31);
  return out;
}
function hexOf(bytes) { return Array.from(bytes, function (b) { return b.toString(16).padStart(2, '0'); }).join(''); }
function encodeKey(prefix, hex) {
  if (!HEX64.test(hex)) throw new Error('The key must contain 64 lowercase hex digits.');
  var data = [], acc = 0, bits = 0;
  for (var i = 0; i < 64; i += 2) {
    acc = (acc << 8) | parseInt(hex.slice(i, i + 2), 16); bits += 8;
    while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) data.push((acc << (5 - bits)) & 31);
  var mod = polymod(hrpExpand(prefix).concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
  for (var p = 0; p < 6; p++) data.push((mod >>> (5 * (5 - p))) & 31);
  return prefix + '1' + data.map(function (v) { return CHARSET[v]; }).join('');
}
function npubOf(hex) { return encodeKey('npub', hex); }
function pubkeyHex(text) {
  return HEX64.test(text.trim().toLowerCase()) ? text.trim().toLowerCase() : decodeKey('npub', text);
}
function decodeKey(prefix, text) {
  var raw = text.trim(), s = raw.toLowerCase();
  if ((raw !== s && raw !== raw.toUpperCase()) || !s.startsWith(prefix + '1')) throw new Error('Expected a ' + prefix + '1 key.');
  var data = [];
  for (var i = prefix.length + 1; i < s.length; i++) {
    var v = CHARSET.indexOf(s[i]);
    if (v < 0) throw new Error('The key contains an invalid bech32 character.');
    data.push(v);
  }
  if (data.length < 6 || polymod(hrpExpand(prefix).concat(data)) !== 1) throw new Error('The key’s checksum is invalid. Check that you copied the whole key.');
  var acc = 0, bits = 0, out = [];
  data.slice(0, -6).forEach(function (v) {
    acc = (acc << 5) | v; bits += 5;
    while (bits >= 8) { bits -= 8; out.push((acc >>> bits) & 0xff); }
    acc &= (1 << bits) - 1;
  });
  if (out.length !== 32 || bits >= 5 || acc !== 0) throw new Error('Expected a 32-byte key.');
  return hexOf(out);
}
function roomSlug(text) {
  var s = String(text || '').trim().replace(/^#/, '').toLowerCase();
  if (!ROOM.test(s)) throw new Error('Use 1 to 64 characters for the room name. Start with a letter or digit, then use a–z, 0–9, periods, underscores or hyphens.');
  return s;
}
// A room's key: 32 bytes from the browser's CSPRNG, as 'nostr-mailbox setup' makes a
// campaign_key (os.urandom(32).hex()).
function freshRoomKey() { return hexOf(crypto.getRandomValues(new Uint8Array(32))); }
function sortedJson(value) {
  if (Array.isArray(value)) return '[' + value.map(sortedJson).join(',') + ']';
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).filter(function (k) { return value[k] !== undefined; }).sort()
      .map(function (k) { return JSON.stringify(k) + ':' + sortedJson(value[k]); }).join(',') + '}';
  }
  return JSON.stringify(value);
}
// o: { relay, campaign, operator (hex), campaignKey (hex), code, relayAuthUrl? }.
// relayAuthUrl is for a token whose holder dials the relay by another address; the
// console never sets it, since it dials the relay by the name it signs NIP-42 with.
function packInvite(o) {
  if (!/^wss?:\/\/[^/?#]+(\/[A-Za-z0-9._~-]+)*$/.test(String(o.relay))) throw new Error('Use ws:// or wss:// followed by the relay’s hostname and its path, if any, with no trailing slash.');
  if (!HEX64.test(String(o.campaignKey))) throw new Error('The room key must contain 64 lowercase hex digits.');
  if (typeof o.code !== 'string' || o.code === '') throw new Error('The relay invite code is missing.');
  var bundle = { schema: 'cf.transport/1', relay: o.relay, campaign: roomSlug(o.campaign),
                 operator_pubkeys: [npubOf(o.operator)], campaign_key: o.campaignKey, code: o.code,
                 relay_auth_url: o.relayAuthUrl || undefined };
  var bytes = new TextEncoder().encode(sortedJson(bundle)), bin = '';
  bytes.forEach(function (b) { bin += String.fromCharCode(b); });
  return 'nm1_' + btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
// END nm1_ token packer

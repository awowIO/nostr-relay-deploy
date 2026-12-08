// BEGIN org viewer engine
// tests/test_hydrate.py runs this block under Node, after the nm1_ token packer and the
// secp256k1 blocks, on a topic journal nostr-mailbox itself wrote. Everything the Org
// viewer reads passes through here, read as nostr-mailbox reads it:
//   NIP-44 v2 with its pairwise and epoch conversation keys (nip44.py), on SHA-256, HMAC,
//   HKDF and ChaCha20 written out below, since Web Crypto has no ChaCha20;
//   NIP-59 gift wraps (1059 → seal 13 → rumor, giftwrap.unwrap) whose kind 8892 rumor
//   carries a topic's epoch keys (keyring.parse_delivery), and the keyring files a member
//   imports by hand;
//   kind 8891 messages (v0.2; v0.3 to and urgency; v0.4 meta) and kind 8884 handoff
//   packets, opened with the key of the epoch they name (profile.decrypt_record), one
//   canonical message per (author, idempotency key), the earliest copy (backend._read).
// A field a later version adds is kept and shown, never a reason to refuse. Nothing here
// touches the page or the network.
var ORG = (function () {
  var te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
  var KEYRING = 'cf.keyring/1', KEYRING_FILE = 'cf.keyring-file/1', SCHEMA = 'cf.campaign/1';
  var KIND = { SEAL: 13, GIFT_WRAP: 1059, CREATE_GROUP: 9007, HANDOFF: 8884, MESSAGE: 8891, EPOCH_KEYS: 8892,
               GROUP_META: 39000, GROUP_ADMINS: 39001, GROUP_MEMBERS: 39002 };
  var MODES = ['create', 'full_history', 'forward_only', 'rotate'];          // keyring.MODES
  var URGENCIES = ['fyi', 'action', 'blocker'];                              // backend.URGENCIES
  var ACTION_KINDS = ['handoff', 'question', 'alert'];                       // backend.ACTION_KINDS
  var KINDS = ['message', 'finding', 'review', 'receipt', 'alert', 'handoff', 'question', 'note'];
  var META_KEYS = ['machine', 'harness', 'session_id'];                      // origin.META_KEYS
  var HANDOFF_FIELDS = [['original_goal', 'Original goal'], ['open_condition', 'Open condition'],
                        ['evidence_and_rejected_routes', 'Evidence & rejected routes'], ['next_action', 'Next action']];
  var JOIN_NOTICE = 'member-joined:';             // cli.cmd_join's introduction on the bus
  var MAX_EVENT_BYTES = 16384;                    // profile.MAX_EVENT_BYTES
  var SLUG = /^[a-z0-9][a-z0-9._-]{0,63}$/, TOPIC_ID = /^[A-Za-z0-9_-]{1,64}$/;
  var EPOCH = /^[1-9][0-9]{0,8}$/, HEX = /^[0-9a-f]{64}$/, MESSAGE_KIND = /^[a-z][a-z0-9_-]{0,31}$/;
  var EVENT_FIELDS = 'content,created_at,id,kind,pubkey,sig,tags', RUMOR_FIELDS = 'content,created_at,id,kind,pubkey,tags';

  function fail(message, code) { var err = new Error(message); err.code = code || ''; return err; }
  function isObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function cat(a, b) { var out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out; }
  function same(a, b) { if (a.length !== b.length) return false; var d = 0; for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
  function values(e, name) { return e.tags.filter(function (t) { return t[0] === name && t.length > 1; }).map(function (t) { return t[1]; }); }
  function sameList(a, b) { return JSON.stringify(a) === JSON.stringify(b); }
  function parseJson(text, what) {
    try { return JSON.parse(text); } catch (err) { throw fail(what + ' is not JSON'); }
  }

  // ------------------------------------------------------------ SHA-256, HMAC, HKDF
  var K = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  function sha256(data) {
    var len = data.length, total = Math.ceil((len + 9) / 64) * 64, buf = new Uint8Array(total);
    buf.set(data); buf[len] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    dv.setUint32(total - 4, (len * 8) >>> 0);
    var h = [0x6a09e667 | 0, 0xbb67ae85 | 0, 0x3c6ef372 | 0, 0xa54ff53a | 0, 0x510e527f | 0, 0x9b05688c | 0, 0x1f83d9ab | 0, 0x5be0cd19 | 0];
    var w = new Int32Array(64);
    for (var off = 0; off < total; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = dv.getInt32(off + 4 * i);
      for (i = 16; i < 64; i++) {
        var x = w[i - 15], y = w[i - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var t1 = (k + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        k = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h = [(h[0] + a) | 0, (h[1] + b) | 0, (h[2] + c) | 0, (h[3] + d) | 0, (h[4] + e) | 0, (h[5] + f) | 0, (h[6] + g) | 0, (h[7] + k) | 0];
    }
    var out = new Uint8Array(32), ov = new DataView(out.buffer);
    h.forEach(function (v, j) { ov.setInt32(4 * j, v); });
    return out;
  }
  function hmac(key, msg) {
    if (key.length > 64) key = sha256(key);
    var block = new Uint8Array(64); block.set(key);
    var inner = block.map(function (v) { return v ^ 0x36; }), outer = block.map(function (v) { return v ^ 0x5c; });
    return sha256(cat(outer, sha256(cat(inner, msg))));
  }
  function hkdfExpand(prk, info, length) {
    var out = new Uint8Array(0), block = new Uint8Array(0);
    for (var counter = 1; out.length < length; counter++) {
      block = hmac(prk, cat(cat(block, info), Uint8Array.of(counter)));
      out = cat(out, block);
    }
    return out.slice(0, length);
  }

  // ------------------------------------------------------------------- ChaCha20
  function qr(x, a, b, c, d) {
    x[a] += x[b]; var v = x[d] ^ x[a]; x[d] = (v << 16) | (v >>> 16);
    x[c] += x[d]; v = x[b] ^ x[c]; x[b] = (v << 12) | (v >>> 20);
    x[a] += x[b]; v = x[d] ^ x[a]; x[d] = (v << 8) | (v >>> 24);
    x[c] += x[d]; v = x[b] ^ x[c]; x[b] = (v << 7) | (v >>> 25);
  }
  function chacha20(key, nonce, data) {
    var st = new Uint32Array(16), x = new Uint32Array(16), ks = new Uint8Array(64), kd = new DataView(ks.buffer);
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    var kv = new DataView(key.buffer, key.byteOffset, 32), nv = new DataView(nonce.buffer, nonce.byteOffset, 12);
    for (var i = 0; i < 8; i++) st[4 + i] = kv.getUint32(4 * i, true);
    for (i = 0; i < 3; i++) st[13 + i] = nv.getUint32(4 * i, true);
    var out = new Uint8Array(data.length);
    for (var pos = 0, ctr = 0; pos < data.length; pos += 64, ctr++) {
      st[12] = ctr >>> 0; x.set(st);
      for (var r = 0; r < 10; r++) {
        qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
        qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
      }
      for (i = 0; i < 16; i++) kd.setUint32(4 * i, (x[i] + st[i]) >>> 0, true);
      for (var j = 0, n = Math.min(64, data.length - pos); j < n; j++) out[pos + j] = data[pos + j] ^ ks[j];
    }
    return out;
  }

  // -------------------------------------------------------------------- NIP-44 v2
  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64decode(text) {
    if (text.length % 4 || /[^A-Za-z0-9+/=]/.test(text) || /=[^=]/.test(text)) throw fail('invalid base64');
    var s = text.replace(/=+$/, ''), out = new Uint8Array(Math.floor(s.length * 3 / 4)), acc = 0, bits = 0, o = 0;
    for (var i = 0; i < s.length; i++) {
      acc = ((acc << 6) | B64.indexOf(s[i])) & 0xffffff; bits += 6;
      if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 0xff; }
    }
    return out.subarray(0, o);
  }
  function paddedLength(n) {
    if (n <= 32) return 32;
    var next = Math.pow(2, Math.ceil(Math.log2(n))), chunk = next <= 256 ? 32 : next / 8;
    return chunk * (Math.floor((n - 1) / chunk) + 1);
  }
  function unpad(padded) {
    var n = (padded[0] << 8) | padded[1], at = 2;
    if (n === 0) {                                  // the extended prefix, for 64 KiB and more
      n = padded[2] * 0x1000000 + (padded[3] << 16) + (padded[4] << 8) + padded[5]; at = 6;
      if (n < 65536) throw fail('invalid padding');
    }
    var body = padded.subarray(at, at + n);
    if (n === 0 || body.length !== n || padded.length !== at + paddedLength(n)) throw fail('invalid padding');
    return body;
  }
  function nip44Decrypt(payload, conv) {
    if (typeof payload !== 'string' || payload.length < 132 || payload[0] === '#') throw fail('the payload is not NIP-44 v2 ciphertext');
    var data = b64decode(payload);
    if (data.length < 99) throw fail('invalid NIP-44 payload size');
    if (data[0] !== 2) throw fail('unknown NIP-44 version ' + data[0]);
    var nonce = data.subarray(1, 33), ct = data.subarray(33, data.length - 32), mac = data.subarray(data.length - 32);
    var keys = hkdfExpand(conv, nonce, 76);
    if (!same(hmac(keys.subarray(44, 76), cat(nonce, ct)), mac)) throw fail('invalid MAC (another key, or altered ciphertext)', 'mac');
    try { return td.decode(unpad(chacha20(keys.subarray(0, 32), keys.subarray(32, 44), ct))); }
    catch (err) { throw fail('the plaintext is not padded UTF-8: ' + err.message); }
  }
  // nip44.conversation_key: HKDF-extract(salt 'nip44-v2', the x coordinate of secret · peer).
  function conversationKey(secret, peerHex) {
    if (!HEX.test(peerHex)) throw fail('a peer key is 64 lowercase hex');
    var point = liftX(big(unhex(peerHex)));
    if (point === null) throw fail('the peer key is not on secp256k1');
    var shared = mul(scalar(secret), point[0], point[1]);
    if (shared === null) throw fail('the shared point is at infinity');
    return hmac(te.encode('nip44-v2'), bigBytes(affine(shared)[0]));
  }
  // nip44.campaign_conversation_key: HKDF-extract(salt 'nip44-v2:<campaign>', the epoch key).
  var EPOCH_CONV = new Map();
  function epochConversation(campaign, keyHex) {
    var id = campaign + '\x1f' + keyHex, conv = EPOCH_CONV.get(id);
    if (!conv) { conv = hmac(te.encode('nip44-v2:' + campaign), unhex(keyHex)); EPOCH_CONV.set(id, conv); }
    return conv;
  }

  // ---------------------------------------------------------------------- events
  function eventId(e) { return hexOf(sha256(te.encode(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content])))); }
  function checkShape(e, fields) {
    if (!isObject(e) || Object.keys(e).sort().join() !== fields) throw fail('not an event with exactly ' + fields.replace(/,/g, ', '));
    if (!HEX.test(e.pubkey) || !HEX.test(e.id)) throw fail('pubkey and id are 64 lowercase hex');
    if (!Number.isInteger(e.created_at) || e.created_at < 0 || !Number.isInteger(e.kind)) throw fail('created_at and kind are integers');
    if (typeof e.content !== 'string') throw fail('content is a string');
    if (!Array.isArray(e.tags) || !e.tags.every(function (t) { return Array.isArray(t) && t.length && t.every(function (v) { return typeof v === 'string'; }); })) throw fail('every tag is a non-empty list of strings');
  }
  // NIP-01: the id is the hash of the event, and the signature is the author's over it.
  async function verifyEvent(e) {
    checkShape(e, EVENT_FIELDS);
    if (!/^[0-9a-f]{128}$/.test(e.sig)) throw fail('sig is 128 lowercase hex');
    if (eventId(e) !== e.id) throw fail('the id is not the hash of the event: it was altered after signing');
    if (!await schnorrVerify(unhex(e.id), unhex(e.pubkey), unhex(e.sig))) throw fail('the signature does not verify under its pubkey');
    return e;
  }
  function wireBytes(e) {
    return te.encode(JSON.stringify({ id: e.id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: e.sig })).length;
  }

  // ---------------------------------------------------------- NIP-59 and keyrings
  // giftwrap.unwrap: decrypt(peer, payload) is the signer's own pairwise NIP-44, so a
  // NIP-07 extension opens a wrap without its key ever reaching this page.
  async function unwrap(wrap, me, decrypt) {
    if (wrap.kind !== KIND.GIFT_WRAP) throw fail('kind ' + wrap.kind + ' is not a gift wrap');
    if (!sameList(values(wrap, 'p'), [me])) throw fail('this gift wrap is not addressed to this key alone');
    var seal, rumor;
    try { seal = parseJson(await decrypt(wrap.pubkey, wrap.content), 'the sealed event'); }
    catch (err) { throw fail('the gift wrap does not open for this key: ' + err.message); }
    try { await verifyEvent(seal); } catch (err) { throw fail('the seal inside is not a validly signed event: ' + err.message); }
    if (seal.kind !== KIND.SEAL || seal.tags.length) throw fail('the inner event is not a NIP-59 seal (kind 13, no tags)');
    try { rumor = parseJson(await decrypt(seal.pubkey, seal.content), 'the rumor'); }
    catch (err) { throw fail('the seal does not open for this key: ' + err.message); }
    checkShape(rumor, RUMOR_FIELDS);
    if (rumor.pubkey !== seal.pubkey) throw fail('the rumor names another author than the key that sealed it');
    if (eventId(rumor) !== rumor.id) throw fail('the rumor id is not the hash of the rumor');
    return { id: rumor.id, author: seal.pubkey, kind: rumor.kind, created_at: rumor.created_at, tags: rumor.tags, content: rumor.content, wrap: wrap.id };
  }
  function readEpochs(raw, what) {
    if (!isObject(raw) || !Object.keys(raw).length) throw fail(what + ': epochs must be a non-empty object of epoch → key');
    var epochs = new Map();
    Object.keys(raw).forEach(function (n) {
      if (!EPOCH.test(n)) throw fail(what + ': an epoch is not a positive integer');
      if (typeof raw[n] !== 'string' || !HEX.test(raw[n])) throw fail(what + ': an epoch key is not 64 lowercase hex');
      epochs.set(Number(n), raw[n]);
    });
    return epochs;
  }
  // keyring.parse_delivery, field by field.
  function parseDelivery(rumor) {
    if (rumor.kind !== KIND.EPOCH_KEYS) throw fail('kind ' + rumor.kind + ' carries no epoch keys');
    var body = parseJson(rumor.content, 'the epoch-key delivery');
    if (!isObject(body) || body.schema !== KEYRING) throw fail('the epoch-key delivery is not ' + KEYRING);
    if (MODES.indexOf(body.mode) < 0) throw fail('the epoch-key delivery mode is not one of ' + MODES.join(', '));
    if (typeof body.campaign !== 'string' || typeof body.topic !== 'string') throw fail('the epoch-key delivery names no campaign or topic');
    var epochs = readEpochs(body.epochs, 'the epoch-key delivery');
    if (body.current !== Math.max.apply(null, Array.from(epochs.keys()))) throw fail('the epoch-key delivery names a current epoch it does not carry');
    if (!sameList(values(rumor, 'h'), [body.topic]) || !sameList(values(rumor, 't'), [body.campaign])) throw fail('the epoch-key delivery’s tags do not name the topic it carries');
    return { campaign: body.campaign, topic: body.topic, name: typeof body.name === 'string' ? body.name : body.topic,
             epochs: epochs, author: rumor.author, at: rumor.created_at, source: 'gift wrap ' + rumor.wrap.slice(0, 8) };
  }
  // What a member pastes: the keyring file nostr-mailbox keeps (cf.keyring-file/1, at
  // <home>/keyrings/<persona>/<topic>.json), a delivery's body (cf.keyring/1), or a list.
  function readKeyrings(text) {
    var data = parseJson(String(text || '').trim(), 'the keyring');
    var list = Array.isArray(data) ? data : [data];
    if (!list.length) throw fail('the list holds no keyring');
    return list.map(function (ring, i) {
      var what = list.length > 1 ? 'keyring ' + (i + 1) : 'the keyring', topic;
      if (!isObject(ring)) throw fail(what + ' is not a JSON object');
      if (ring.schema === KEYRING_FILE) topic = ring.name;
      else if (ring.schema === KEYRING) topic = ring.topic;
      else throw fail(what + ' is neither a ' + KEYRING_FILE + ' file nor a ' + KEYRING + ' delivery');
      if (typeof ring.campaign !== 'string' || !SLUG.test(ring.campaign)) throw fail(what + ' names no campaign');
      if (typeof topic !== 'string' || !TOPIC_ID.test(topic)) throw fail(what + ' names no topic');
      return { campaign: ring.campaign, topic: topic, name: topic, epochs: readEpochs(ring.epochs, what), author: null, at: 0, source: 'imported' };
    });
  }
  // One ring per topic. A second key for an epoch already held is kept beside it: each
  // record is opened by whichever key its MAC accepts, and the conflict is reported.
  function addRing(rings, d) {
    var ring = rings.get(d.topic);
    if (!ring) { ring = { topic: d.topic, campaign: d.campaign, name: d.name, epochs: new Map(), sources: [], conflicts: [] }; rings.set(d.topic, ring); }
    if (ring.campaign !== d.campaign) throw fail('a keyring for #' + d.topic + ' names campaign ' + d.campaign + ', the one held names ' + ring.campaign + '; not merged');
    d.epochs.forEach(function (key, n) {
      var keys = ring.epochs.get(n) || [];
      if (keys.indexOf(key) < 0) { if (keys.length) ring.conflicts.push(n); keys.push(key); }
      ring.epochs.set(n, keys);
    });
    ring.sources.push(d.source);
    return ring;
  }
  function heldEpochs(ring) { return Array.from(ring.epochs.keys()).sort(function (a, b) { return b - a; }); }

  // ------------------------------------------------------------- campaign records
  // nostr-mailbox's opaque handle for an idempotency key (backend._key_tag).
  function keyTag(campaign, channel, key) { return hexOf(sha256(te.encode([campaign, channel, key].join('\x1f')))); }
  // profile.admit + decrypt_record + decode: the cap, the group, the epoch the record
  // names (or, naming none, every held key newest first), then the envelope.
  function openRecord(e, ring, recordType) {
    var size = wireBytes(e);
    if (size > MAX_EVENT_BYTES) throw fail(size + ' bytes is over the ' + MAX_EVENT_BYTES + '-byte campaign event cap');
    if (!sameList(values(e, 'h'), [ring.topic])) throw fail('group tag ' + JSON.stringify(values(e, 'h')) + ' is not #' + ring.topic);
    var named = values(e, 'epoch');
    if (named.length > 1 || (named.length && !EPOCH.test(named[0]))) throw fail('epoch tag ' + JSON.stringify(named) + ' is not one positive integer');
    var epochs = named.length ? [Number(named[0])] : heldEpochs(ring), raw = null, epoch = null;
    if (named.length && !ring.epochs.has(epochs[0])) {
      throw fail('no key for epoch ' + epochs[0] + ' of #' + ring.topic + ' (held: ' + heldEpochs(ring).join(', ') + '): written before this key was admitted, or after it was revoked', 'epoch');
    }
    epochs.forEach(function (n) {
      (ring.epochs.get(n) || []).forEach(function (key) {
        if (raw !== null) return;
        try { raw = nip44Decrypt(e.content, epochConversation(ring.campaign, key)); epoch = n; }
        catch (err) { if (err.code !== 'mac') throw fail('NIP-44 v2 decryption failed: ' + err.message); }
      });
    });
    if (raw === null) throw fail('NIP-44 v2 decryption failed: no held key ' + (named.length ? 'of epoch ' + named[0] + ' ' : '') + 'opens it', 'mac');
    var body = parseJson(raw, 'the content');
    if (!isObject(body)) throw fail('the content is not a JSON object');
    var expected = [['schema', SCHEMA], ['type', recordType], ['campaign', ring.campaign]];
    expected.forEach(function (pair) {
      if (body[pair[0]] !== pair[1]) throw fail('content ' + pair[0] + ' is not ' + JSON.stringify(pair[1]));
      delete body[pair[0]];
    });
    return { payload: body, epoch: epoch };
  }
  function text(p, name, required) {
    var v = p[name];
    if (v === undefined || v === null) { if (required) throw fail('missing field ' + JSON.stringify(name)); return ''; }
    if (typeof v !== 'string') throw fail('field ' + JSON.stringify(name) + ' must be a string');
    return v;
  }
  function strings(p, name) {
    var v = p[name];
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v) || !v.every(function (s) { return typeof s === 'string'; })) throw fail('field ' + JSON.stringify(name) + ' must be a list of strings');
    return v;
  }
  function extras(p, known) {
    var out = {};
    Object.keys(p).forEach(function (k) { if (known.indexOf(k) < 0) out[k] = p[k]; });
    return out;
  }
  // backend._message, kept open to what a later version adds: an unknown field or meta
  // key is carried along, a known one of the wrong shape is refused as nostr-mailbox does.
  function decodeMessage(e, ring) {
    if (e.kind !== KIND.MESSAGE) throw fail('kind ' + e.kind + ' is not a message (8891)');
    var t = values(e, 't'), prefix = ring.campaign + ':';
    if (t.length !== 1 || t[0].indexOf(prefix) !== 0 || !SLUG.test(t[0].slice(prefix.length))) {
      throw fail('routing tag ' + JSON.stringify(t) + ' is not ' + prefix + '<channel>');
    }
    var channel = t[0].slice(prefix.length), opened = openRecord(e, ring, 'message'), p = opened.payload;
    var body = text(p, 'body', true), kind = text(p, 'kind', true), key = text(p, 'key', true);
    if (!body.trim()) throw fail('a message needs a body');
    if (!MESSAGE_KIND.test(kind)) throw fail('message kind ' + JSON.stringify(kind) + ' must match ' + MESSAGE_KIND.source);
    if (!key) throw fail('empty idempotency key');
    var reply = text(p, 'reply_to', false) || null;
    if (reply !== null && !HEX.test(reply)) throw fail('reply_to is the id of the message answered');
    var urgency = text(p, 'urgency', false) || null;
    if (urgency !== null && URGENCIES.indexOf(urgency) < 0) throw fail('urgency ' + JSON.stringify(urgency) + ' must be one of ' + URGENCIES.join(', '));
    var meta = {};
    if (p.meta !== undefined && p.meta !== null) {
      if (!isObject(p.meta)) throw fail('meta is an object of machine, harness and session_id');
      Object.keys(p.meta).forEach(function (k) {
        if (typeof p.meta[k] === 'string' && p.meta[k].trim()) meta[k] = p.meta[k].trim();
      });
    }
    if (!sameList(values(e, 'i'), [keyTag(ring.campaign, channel, key)])) throw fail('i tag is not the digest of the message’s own key');
    if (!sameList(values(e, 'e'), reply ? [reply] : [])) throw fail('e tag does not match reply_to');
    return { type: 'message', id: e.id, author: e.pubkey, created_at: e.created_at, topic: ring.topic, channel: channel,
             campaign: ring.campaign, epoch: opened.epoch, kind: kind, subject: text(p, 'subject', false), body: body,
             refs: strings(p, 'refs'), reply_to: reply, to: strings(p, 'to'), urgency: urgency, meta: meta, key: key,
             extra: extras(p, ['body', 'kind', 'key', 'subject', 'refs', 'reply_to', 'to', 'urgency', 'meta']) };
  }
  // CampaignSession.handoff: the four fields and the seat it names, on the campaign's
  // own routing tag.
  function decodeHandoff(e, ring) {
    if (e.kind !== KIND.HANDOFF) throw fail('kind ' + e.kind + ' is not a handoff (8884)');
    if (!sameList(values(e, 't'), [ring.campaign])) throw fail('routing tag ' + JSON.stringify(values(e, 't')) + ' is not ' + ring.campaign);
    var opened = openRecord(e, ring, 'handoff'), p = opened.payload, fields = {};
    HANDOFF_FIELDS.forEach(function (pair) {
      fields[pair[0]] = text(p, pair[0], true);
      if (!fields[pair[0]].trim()) throw fail('handoff field ' + JSON.stringify(pair[1]) + ' is empty');
    });
    var seat = text(p, 'for_seat', false);
    return { type: 'handoff', id: e.id, author: e.pubkey, created_at: e.created_at, topic: ring.topic, channel: null,
             campaign: ring.campaign, epoch: opened.epoch, kind: 'handoff', subject: 'Handoff packet' + (seat ? ' for ' + seat : ''),
             body: HANDOFF_FIELDS.map(function (pair) { return pair[1] + ': ' + fields[pair[0]]; }).join('\n\n'),
             fields: fields, refs: [], reply_to: null, to: seat ? [seat] : [], urgency: null, meta: {}, key: null,
             extra: extras(p, HANDOFF_FIELDS.map(function (pair) { return pair[0]; }).concat(['for_seat'])) };
  }

  // ------------------------------------------------------------ the journal, read
  function byTime(a, b) { return a.created_at - b.created_at || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); }
  // backend._read: per topic and channel, one message per (author, key), its earliest
  // copy; a reply to a discarded copy answers the message it was a copy of.
  function journal(records) {
    var first = new Map(), alias = new Map(), copies = new Map(), out = [];
    records.slice().sort(byTime).forEach(function (m) {
      if (m.type !== 'message') { out.push(m); return; }
      var slot = [m.topic, m.channel, m.author, m.key].join('\x1f'), canon = first.get(slot);
      if (canon) { alias.set(m.id, canon.id); copies.set(canon.id, copies.get(canon.id) + 1); return; }
      first.set(slot, m); alias.set(m.id, m.id); copies.set(m.id, 1); out.push(m);
    });
    var byId = new Map(out.map(function (m) { return [m.id, m]; }));
    return { records: out, alias: alias, copies: copies, byId: byId,
             parentOf: function (m) { return m.reply_to ? byId.get(alias.get(m.reply_to) || m.reply_to) || null : null; } };
  }
  // backend.Message.effective_urgency, worked out on read.
  function effectiveUrgency(m) {
    if (m.urgency) return m.urgency;
    if (ACTION_KINDS.indexOf(m.kind) >= 0) return 'action';
    if (m.kind === 'note') return 'fyi';
    return m.to.length || m.reply_to ? 'action' : 'fyi';
  }
  function isJoinNotice(m) { return m.type === 'message' && m.subject.indexOf(JOIN_NOTICE) === 0; }
  // Who sent it: with v0.4 meta, one key's (harness, machine, session) seat; before it,
  // the key alone.
  function senderOf(m) {
    var meta = m.meta || {};
    if (meta.harness || meta.machine || meta.session_id) {
      return { id: ['seat', m.author, meta.harness || '', meta.machine || '', meta.session_id || ''].join('\x1f'), author: m.author,
               harness: meta.harness || null, machine: meta.machine || null, session: meta.session_id || null, legacy: false };
    }
    return { id: 'key\x1f' + m.author, author: m.author, harness: null, machine: null, session: null, legacy: true };
  }
  // A harness slug as its family, for the colour it wears: antigravity-client is antigravity.
  function harnessFamily(slug) {
    var s = String(slug || '').toLowerCase();
    if (!s) return 'none';
    var families = [['claude', /claude/], ['codex', /codex/], ['antigravity', /antigravity|gemini|\bagy\b/], ['cursor', /cursor/],
                    ['chatgpt', /chatgpt|openai/], ['cli', /^(cli|crosswire|nostr-mailbox)$/], ['web', /^web(-|$)/]];
    for (var i = 0; i < families.length; i++) if (families[i][1].test(s)) return families[i][0];
    return 'other';
  }
  function summarize(records) {
    var topics = new Map(), senders = new Map(), harnesses = new Map(), kinds = new Set(KINDS), handoffs = 0;
    records.forEach(function (m) {
      var t = topics.get(m.topic) || { count: 0, last: 0 };
      t.count += 1; t.last = Math.max(t.last, m.created_at); topics.set(m.topic, t);
      var who = senderOf(m), s = senders.get(who.id) || { sender: who, count: 0, last: 0 };
      s.count += 1; s.last = Math.max(s.last, m.created_at); senders.set(who.id, s);
      var h = who.harness || '';
      harnesses.set(h, (harnesses.get(h) || 0) + 1);
      kinds.add(m.kind);
      if (m.type === 'handoff') handoffs += 1;
    });
    return { topics: topics, senders: senders, harnesses: harnesses, kinds: Array.from(kinds), handoffs: handoffs };
  }
  // f: { topic, sender, harness ('' for no meta), urgency, kind, text, hideJoins }.
  function matches(m, f) {
    var meta = m.meta || {};
    if (f.topic && m.topic !== f.topic) return false;
    if (f.sender && senderOf(m).id !== f.sender) return false;
    if (f.harness !== null && f.harness !== undefined && (meta.harness || '') !== f.harness) return false;
    if (f.urgency && effectiveUrgency(m) !== f.urgency) return false;
    if (f.kind && m.kind !== f.kind) return false;
    if (f.hideJoins && isJoinNotice(m)) return false;
    var needle = String(f.text || '').trim().toLowerCase();
    if (needle) {
      var hay = [m.subject, m.body, m.id, meta.session_id, meta.machine, meta.harness, m.to.join(' '), m.kind, m.topic, '#' + m.topic].join('\n').toLowerCase();
      if (hay.indexOf(needle) < 0) return false;
    }
    return true;
  }
  // A ref as nostr-mailbox writes one: a blob's sha256, alone or as blob:<sha256>.
  function refLabel(ref) {
    var sha = /^(?:blob:)?([0-9a-f]{64})$/.exec(ref);
    return sha ? { blob: true, text: 'blob:' + sha[1].slice(0, 8) + '…' + sha[1].slice(-4), title: ref } : { blob: false, text: ref, title: ref };
  }
  // Where the viewer may dial: a wss:// relay, or ws:// on this machine for a relay in
  // development. The policy the page is served under admits exactly these.
  function relayAddress(given) {
    var raw = String(given || '').trim(), url;
    try { url = new URL(raw); } catch (err) { throw fail('Enter the relay’s address, such as wss://relay.example.com.'); }
    var local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
    if (url.protocol !== 'wss:' && !(url.protocol === 'ws:' && local)) throw fail('Use wss:// for a relay. ws:// works only for localhost or 127.0.0.1.');
    if (url.username || url.password || url.search || url.hash) throw fail('The relay address cannot carry a user name, a query or a fragment.');
    // The relay's canonical URL (core.js canonicalRelay): the one a NIP-42 proof names, with no trailing slash.
    return url.protocol + '//' + url.host + (url.pathname === '/' ? '' : url.pathname.replace(/\/$/, ''));
  }
  function pad2(n) { return String(n).padStart(2, '0'); }
  function localStamp(ts) {
    var d = new Date(ts * 1000);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }
  function utcStamp(ts) { return new Date(ts * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC'); }
  function ago(ts, at) {
    var s = Math.max(0, at - ts);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    return Math.floor(s / 86400) + ' d ago';
  }

  return { KIND: KIND, KINDS: KINDS, URGENCIES: URGENCIES, META_KEYS: META_KEYS, HANDOFF_FIELDS: HANDOFF_FIELDS,
           nip44Decrypt: nip44Decrypt, conversationKey: conversationKey, epochConversation: epochConversation,
           eventId: eventId, verifyEvent: verifyEvent, values: values, unwrap: unwrap, parseDelivery: parseDelivery,
           readKeyrings: readKeyrings, addRing: addRing, heldEpochs: heldEpochs, keyTag: keyTag,
           decodeMessage: decodeMessage, decodeHandoff: decodeHandoff, journal: journal,
           effectiveUrgency: effectiveUrgency, isJoinNotice: isJoinNotice, senderOf: senderOf,
           harnessFamily: harnessFamily, summarize: summarize, matches: matches, refLabel: refLabel,
           relayAddress: relayAddress, localStamp: localStamp, utcStamp: utcStamp, ago: ago };
})();
// END org viewer engine

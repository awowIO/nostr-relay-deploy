// BEGIN secp256k1
// tests/test_hydrate.py runs this block under Node, after the nm1_ token packer.
// Browser signer. The mailbox web client’s BIP-340 arithmetic with Web Crypto SHA-256.
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const md = (a) => { const r = a % P; return r < 0n ? r + P : r; };
function invert(a, m) {
  let r0 = m, r1 = ((a % m) + m) % m, t0 = 0n, t1 = 1n;
  if (r1 === 0n) throw new Error('no inverse of zero');
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [t0, t1] = [t1, t0 - q * t1]; }
  return ((t0 % m) + m) % m;
}
function powMod(b, e, m) {
  let r = 1n; b %= m;
  while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
  return r;
}
// Jacobian triples [X, Y, Z] with x = X/Z², y = Y/Z³; null is the point at infinity.
function dbl(p) {
  if (p === null) return null;
  const [x, y, z] = p;
  const a = (x * x) % P, b = (y * y) % P, c = (b * b) % P, d = (4n * x * b) % P, e = 3n * a;
  const x3 = md(e * e - 2n * d);
  return [x3, md(e * (d - x3) - 8n * c), (2n * y * z) % P];
}
function addAffine(p, x2, y2) {
  if (p === null) return [x2, y2, 1n];
  const [x1, y1, z1] = p;
  const z1z1 = (z1 * z1) % P;
  const h = md(x2 * z1z1 - x1), r = md(y2 * z1 * z1z1 - y1);
  if (h === 0n) return r === 0n ? dbl(p) : null;
  const hh = (h * h) % P, hhh = (h * hh) % P, v = (x1 * hh) % P;
  const x3 = md(r * r - hhh - 2n * v);
  return [x3, md(r * (v - x3) - y1 * hhh), (z1 * h) % P];
}
function affine(p) {
  const zi = invert(p[2], P), zi2 = (zi * zi) % P;
  return [(p[0] * zi2) % P, (p[1] * zi2 % P) * zi % P];
}
function affineAll(points) {
  let running = 1n; const prefix = [];
  for (const p of points) { prefix.push(running); running = (running * p[2]) % P; }
  let inv = invert(running, P); const out = new Array(points.length);
  for (let i = points.length - 1; i >= 0; i--) {
    const [x, y, z] = points[i];
    const zi = (inv * prefix[i]) % P; inv = (inv * z) % P;
    const zi2 = (zi * zi) % P;
    out[i] = [(x * zi2) % P, (y * zi2 % P) * zi % P];
  }
  return out;
}
function multiples(x, y) {               // [1·Q … 15·Q], affine
  const jac = []; let acc = null;
  for (let i = 0; i < 15; i++) { acc = addAffine(acc, x, y); jac.push(acc); }
  return affineAll(jac);
}
let G_TABLE = null;                      // row i: the multiples of 16^i·G
function gTable() {
  if (G_TABLE === null) {
    const rows = []; let base = [GX, GY];
    for (let i = 0; i < 64; i++) {
      const row = multiples(base[0], base[1]); rows.push(row);
      base = affine(addAffine([row[14][0], row[14][1], 1n], base[0], base[1]));
    }
    G_TABLE = rows;
  }
  return G_TABLE;
}
function mulG(k, acc = null) {
  const t = gTable(), h = k.toString(16);
  for (let i = 0; i < h.length; i++) {
    const digit = parseInt(h[h.length - 1 - i], 16);
    if (digit) acc = addAffine(acc, t[i][digit - 1][0], t[i][digit - 1][1]);
  }
  return acc;
}
function mul(k, x, y) {
  const m = multiples(x, y), h = k.toString(16).padStart(64, '0'); let acc = null;
  for (let i = 0; i < 64; i++) {
    acc = dbl(dbl(dbl(dbl(acc))));
    const digit = parseInt(h[i], 16);
    if (digit) acc = addAffine(acc, m[digit - 1][0], m[digit - 1][1]);
  }
  return acc;
}
function liftX(x) {
  if (x >= P) return null;
  const ySq = md(powMod(x, 3n, P) + 7n), y = powMod(ySq, (P + 1n) / 4n, P);
  if ((y * y) % P !== ySq) return null;
  return [x, y % 2n === 0n ? y : P - y];
}
function scalar(secret) {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new Error('a secret key is 32 bytes');
  const d = big(secret);
  if (d < 1n || d >= N) throw new Error('secret key is outside the range 1..n-1');
  return d;
}
const utf8 = (text) => new TextEncoder().encode(text);
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
const big = (bytes) => BigInt('0x' + hexOf(bytes));
const unhex = (hex) => Uint8Array.from(hex.match(/../g), (byte) => parseInt(byte, 16));
const bigBytes = (n) => unhex(n.toString(16).padStart(64, '0'));
const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((length, bytes) => length + bytes.length, 0));
  let offset = 0;
  for (const bytes of parts) { out.set(bytes, offset); offset += bytes.length; }
  return out;
}
async function tagged(tag, ...parts) {
  const digest = await sha256(utf8(tag));
  return sha256(concat(digest, digest, ...parts));
}
function getPublicKey(secret) { return bigBytes(affine(mulG(scalar(secret)))[0]); }
async function schnorrVerify(msg, pub, sig) {
  if (!(pub instanceof Uint8Array) || !(sig instanceof Uint8Array) || pub.length !== 32 || sig.length !== 64) return false;
  const pt = liftX(big(pub)); if (pt === null) return false;
  const r = big(sig.subarray(0, 32)), s = big(sig.subarray(32));
  if (r >= P || s >= N) return false;
  const e = big(await tagged('BIP0340/challenge', sig.subarray(0, 32), pub, msg)) % N;
  const minusEP = mul((N - e) % N, pt[0], pt[1]);
  const start = minusEP === null ? null : [...affine(minusEP), 1n];
  const total = mulG(s, start);
  if (total === null) return false;
  const [x, y] = affine(total);
  return y % 2n === 0n && x === r;
}
async function schnorrSign(msg, secret, aux) {
  aux = aux === undefined ? randomBytes(32) : aux;
  if (aux.length !== 32) throw new Error('aux randomness is 32 bytes');
  const d0 = scalar(secret);
  const [px, py] = affine(mulG(d0));
  const d = py % 2n === 0n ? d0 : N - d0;
  const pub = bigBytes(px);
  const masked = bigBytes(d ^ big(await tagged('BIP0340/aux', aux)));
  const k0 = big(await tagged('BIP0340/nonce', masked, pub, msg)) % N;
  if (k0 === 0n) throw new Error('nonce derivation produced zero; sign with fresh aux randomness');
  const [rx, ry] = affine(mulG(k0));
  const k = ry % 2n === 0n ? k0 : N - k0;
  const r = bigBytes(rx);
  const e = big(await tagged('BIP0340/challenge', r, pub, msg)) % N;
  const sig = concat(r, bigBytes((k + e * d) % N));
  if (!await schnorrVerify(msg, pub, sig)) throw new Error('the signature just produced does not verify');
  return sig;
}
// END secp256k1

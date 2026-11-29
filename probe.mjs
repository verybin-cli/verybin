// Probe: verify PrivateBin 1.2.1-era v2 wire format against verybin.com
// Format refs: PrivateBin 1.2.1 js/privatebin.js + js/sjcl-1.0.7.js (see .refs/pb121/)
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const BASE = 'https://www.verybin.com/';
const text = process.argv[2] ?? 'verybin-cli probe test paste\nHello from the verybin CLI probe.';
const password = process.env.PROBE_PW || '';

// 256-bit key as base64 string WITH padding (getSymmetricKey: fromBits(words, 0))
const keyStr = crypto.randomBytes(32).toString('base64');
// PBKDF2 input: key string, or key string + hex(sha256(password))
const passStr = password
  ? keyStr + crypto.createHash('sha256').update(password, 'utf8').digest('hex')
  : keyStr;

const salt = crypto.randomBytes(8);   // cachedPbkdf2: randomWords(2)
const iv = crypto.randomBytes(16);    // defaults: randomWords(4)
const key = crypto.pbkdf2Sync(passStr, salt, 10000, 32, 'sha256'); // iter: 1E4

// compress(): Base64(RawDeflate(utf8(text)))
// compress(): deflate, then Base64.toBase64 = btoa(utob(u)) — UTF-8-escape
// every byte ≥ 0x80 before base64 (matches verybin's base64-2.4.5 pairing)
const deflated = zlib.deflateRawSync(Buffer.from(text, 'utf8'));
const utobbed = deflated.toString('latin1').replace(/[^\x00-\x7F]/g, (ch) => {
  const cc = ch.charCodeAt(0);
  return String.fromCharCode(192 | (cc >> 6)) + String.fromCharCode(128 | (cc & 63));
});
const compressed = Buffer.from(utobbed, 'latin1').toString('base64');
// AES-256-GCM, 128-bit tag appended to ciphertext (sjcl.mode.gcm: concat(data, tag))
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([c.update(compressed), c.final(), c.getAuthTag()]);

// sjcl.encrypt JSON output layout
const data = JSON.stringify({
  iv: iv.toString('base64'),
  v: 1,
  iter: 10000,
  ks: 256,
  ts: 128,
  mode: 'gcm',
  adata: '',
  cipher: 'aes',
  salt: salt.toString('base64'),
  ct: ct.toString('base64'),
});

const body = new URLSearchParams({
  data,
  expire: '1day',
  formatter: 'plaintext',
  burnafterreading: '0',
  opendiscussion: '0',
});

const res = await fetch(BASE, {
  method: 'POST',
  headers: {
    'X-Requested-With': 'JSONHttpRequest',
    'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
    'User-Agent': process.env.PROBE_UA ?? 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36',
  },
  body,
});
console.log('HTTP', res.status);
const resp = await res.text();
console.log(resp);
try {
  const j = JSON.parse(resp);
  if (j.status === 0) {
    console.log('URL:', `${BASE}?${j.id}#${keyStr}`);
    console.log('DELETETOKEN:', j.deletetoken);
  }
} catch {}

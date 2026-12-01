"""Zero-pip-dependency cryptographic primitives backed by Node.js node:crypto and Python stdlib."""

from __future__ import annotations

import atexit
import base64
import hashlib
import hmac
import json
import os
import subprocess
import threading
import zlib
from typing import Optional, Tuple


class CryptoAuthError(ValueError):
    """Raised when AEAD tag verification or cryptographic validation fails."""


_NODE_WORKER_SCRIPT = r"""
const crypto = require('node:crypto');
const readline = require('node:readline');

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

function padHex32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  const out = Buffer.alloc(32, 0);
  buf.copy(out, 32 - buf.length);
  return out;
}

function handle(req) {
  const op = req.op;
  if (op === 'ecdh_gen') {
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    return {
      ok: true,
      priv: padHex32(ecdh.getPrivateKey()).toString('hex'),
      pub: ecdh.getPublicKey(null, 'uncompressed').toString('hex'),
    };
  }
  if (op === 'ecdh_pub') {
    const priv = Buffer.from(req.priv, 'hex');
    if (priv.length !== 32) throw new Error('priv must be 32 bytes');
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.setPrivateKey(priv);
    return {
      ok: true,
      pub: ecdh.getPublicKey(null, 'uncompressed').toString('hex'),
    };
  }
  if (op === 'ecdh_shared') {
    const priv = Buffer.from(req.priv, 'hex');
    const peer = Buffer.from(req.peer, 'hex');
    if (priv.length !== 32) throw new Error('priv must be 32 bytes');
    if (peer.length !== 65 || peer[0] !== 0x04) {
      throw new Error('peer public key must be 65-byte uncompressed X9.62 point');
    }
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.setPrivateKey(priv);
    const secret = ecdh.computeSecret(peer);
    if (secret.length !== 32) throw new Error('unexpected shared secret length');
    return {
      ok: true,
      secret: secret.toString('hex'),
    };
  }
  if (op === 'gcm_enc') {
    const alg = req.alg;
    const key = Buffer.from(req.key, 'hex');
    const iv = Buffer.from(req.iv, 'hex');
    const pt = Buffer.from(req.pt, 'hex');
    const aad = req.aad ? Buffer.from(req.aad, 'hex') : Buffer.alloc(0);
    const cipher = crypto.createCipheriv(alg, key, iv, { authTagLength: 16 });
    if (aad.length > 0) cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      ok: true,
      out: Buffer.concat([ct, tag]).toString('hex'),
    };
  }
  if (op === 'gcm_dec') {
    const alg = req.alg;
    const key = Buffer.from(req.key, 'hex');
    const iv = Buffer.from(req.iv, 'hex');
    const data = Buffer.from(req.data, 'hex');
    const aad = req.aad ? Buffer.from(req.aad, 'hex') : Buffer.alloc(0);
    if (data.length < 16) throw new Error('ciphertext too short for 16-byte GCM tag');
    const ct = data.subarray(0, data.length - 16);
    const tag = data.subarray(data.length - 16);
    const decipher = crypto.createDecipheriv(alg, key, iv, { authTagLength: 16 });
    if (aad.length > 0) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    return {
      ok: true,
      pt: pt.toString('hex'),
    };
  }
  throw new Error('unknown op: ' + op);
}

rl.on('line', (line) => {
  if (!line.trim()) return;
  let id = null;
  try {
    const req = JSON.parse(line);
    id = req.id;
    const res = handle(req);
    res.id = id;
    process.stdout.write(JSON.stringify(res) + '\n');
  } catch (err) {
    process.stdout.write(JSON.stringify({ id, ok: false, error: String(err && err.message ? err.message : err) }) + '\n');
  }
});
""".strip()


class _NodeCryptoWorker:
    """Thread-safe persistent Node.js crypto JSON-lines worker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._next_id = 1

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        node_exe = os.environ.get("NODE_EXE", "node")
        self._proc = subprocess.Popen(
            [node_exe, "-e", _NODE_WORKER_SCRIPT],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        return self._proc

    def call(self, payload: dict) -> dict:
        with self._lock:
            proc = self._ensure_started()
            assert proc.stdin is not None and proc.stdout is not None
            req_id = self._next_id
            self._next_id += 1
            req = dict(payload)
            req["id"] = req_id
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                stderr = proc.stderr.read() if proc.stderr else ""
                self.close()
                raise RuntimeError(f"Node crypto worker terminated unexpectedly: {stderr}")
            resp = json.loads(line)
            if not resp.get("ok"):
                raise CryptoAuthError(resp.get("error", "crypto error"))
            return resp

    def close(self) -> None:
        with self._lock:
            if self._proc is not None:
                try:
                    if self._proc.stdin and not self._proc.stdin.closed:
                        self._proc.stdin.close()
                except OSError:
                    pass
                try:
                    if self._proc.poll() is None:
                        self._proc.terminate()
                        self._proc.wait(timeout=2)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
                self._proc = None


_WORKER = _NodeCryptoWorker()
atexit.register(_WORKER.close)


def close_worker() -> None:
    """Explicitly terminate the persistent Node.js crypto worker."""
    _WORKER.close()


def ecdh_p256_generate() -> Tuple[bytes, bytes]:
    """Generate a NIST P-256 (secp256r1) keypair: (priv_32B, pub_65B_uncompressed)."""
    resp = _WORKER.call({"op": "ecdh_gen"})
    return bytes.fromhex(resp["priv"]), bytes.fromhex(resp["pub"])


def ecdh_p256_pub_from_priv(priv_bytes: bytes) -> bytes:
    """Derive 65-byte uncompressed X9.62 public key from 32-byte P-256 private scalar."""
    if not isinstance(priv_bytes, (bytes, bytearray)) or len(priv_bytes) != 32:
        raise ValueError("priv_bytes must be 32 bytes")
    try:
        resp = _WORKER.call({"op": "ecdh_pub", "priv": bytes(priv_bytes).hex()})
    except CryptoAuthError as exc:
        raise ValueError(str(exc)) from exc
    return bytes.fromhex(resp["pub"])


def ecdh_p256_shared(priv_bytes: bytes, peer_pub_65b: bytes) -> bytes:
    """Compute 32-byte P-256 ECDH shared secret; validates 65-byte on-curve uncompressed point."""
    if not isinstance(priv_bytes, (bytes, bytearray)) or len(priv_bytes) != 32:
        raise ValueError("priv_bytes must be 32 bytes")
    if not isinstance(peer_pub_65b, (bytes, bytearray)) or len(peer_pub_65b) != 65 or peer_pub_65b[0] != 0x04:
        raise ValueError("peer_pub_65b must be 65-byte uncompressed X9.62 point starting with 0x04")
    try:
        resp = _WORKER.call({
            "op": "ecdh_shared",
            "priv": bytes(priv_bytes).hex(),
            "peer": bytes(peer_pub_65b).hex(),
        })
    except CryptoAuthError as exc:
        raise ValueError(str(exc)) from exc
    return bytes.fromhex(resp["secret"])


def aes_256_gcm_encrypt(key32: bytes, iv12: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt plaintext with AES-256-GCM (128-bit tag), returning ciphertext || tag(16B)."""
    if len(key32) != 32:
        raise ValueError("AES-256-GCM requires 32-byte key")
    if len(iv12) != 12:
        raise ValueError("AES-GCM requires 12-byte IV/nonce")
    resp = _WORKER.call({
        "op": "gcm_enc",
        "alg": "aes-256-gcm",
        "key": key32.hex(),
        "iv": iv12.hex(),
        "pt": plaintext.hex(),
        "aad": aad.hex(),
    })
    return bytes.fromhex(resp["out"])


def aes_256_gcm_decrypt(key32: bytes, iv12: bytes, ct_plus_tag: bytes, aad: bytes = b"") -> bytes:
    """Decrypt AES-256-GCM (ct || tag16); raises CryptoAuthError on tag failure."""
    if len(key32) != 32:
        raise ValueError("AES-256-GCM requires 32-byte key")
    if len(iv12) != 12:
        raise ValueError("AES-GCM requires 12-byte IV/nonce")
    if len(ct_plus_tag) < 16:
        raise CryptoAuthError("AES-GCM input shorter than 16-byte tag")
    resp = _WORKER.call({
        "op": "gcm_dec",
        "alg": "aes-256-gcm",
        "key": key32.hex(),
        "iv": iv12.hex(),
        "data": ct_plus_tag.hex(),
        "aad": aad.hex(),
    })
    return bytes.fromhex(resp["pt"])


def aes_128_gcm_encrypt(key16: bytes, iv12: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt plaintext with AES-128-GCM (128-bit tag), returning ciphertext || tag(16B)."""
    if len(key16) != 16:
        raise ValueError("AES-128-GCM requires 16-byte key")
    if len(iv12) != 12:
        raise ValueError("AES-GCM requires 12-byte IV/nonce")
    resp = _WORKER.call({
        "op": "gcm_enc",
        "alg": "aes-128-gcm",
        "key": key16.hex(),
        "iv": iv12.hex(),
        "pt": plaintext.hex(),
        "aad": aad.hex(),
    })
    return bytes.fromhex(resp["out"])


def aes_128_gcm_decrypt(key16: bytes, iv12: bytes, ct_plus_tag: bytes, aad: bytes = b"") -> bytes:
    """Decrypt AES-128-GCM (ct || tag16); raises CryptoAuthError on tag failure."""
    if len(key16) != 16:
        raise ValueError("AES-128-GCM requires 16-byte key")
    if len(iv12) != 12:
        raise ValueError("AES-GCM requires 12-byte IV/nonce")
    if len(ct_plus_tag) < 16:
        raise CryptoAuthError("AES-GCM input shorter than 16-byte tag")
    resp = _WORKER.call({
        "op": "gcm_dec",
        "alg": "aes-128-gcm",
        "key": key16.hex(),
        "iv": iv12.hex(),
        "data": ct_plus_tag.hex(),
        "aad": aad.hex(),
    })
    return bytes.fromhex(resp["pt"])


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def deflate_raw(data: bytes, level: int = 6) -> bytes:
    """Raw RFC 1951 Deflate (Java Deflater(level, nowrap=true), no zlib header)."""
    comp = zlib.compressobj(level=level, wbits=-zlib.MAX_WBITS)
    return comp.compress(data) + comp.flush()


def inflate_raw(data: bytes) -> bytes:
    """Raw RFC 1951 Inflate (Java Inflater(nowrap=true))."""
    return zlib.decompress(data, wbits=-zlib.MAX_WBITS)


def b64url_encode(data: bytes) -> str:
    """RFC 4648 §5 URL-safe Base64 without '=' padding or line wraps."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    """Strict RFC 4648 §5 unpadded Base64URL decoder; rejects '=', '+', '/', whitespace."""
    if not isinstance(s, str):
        raise ValueError("Base64URL input must be str")
    if not s:
        return b""
    for ch in s:
        if ch in "=+/ \t\r\n":
            raise ValueError(f"Illegal Base64URL character {ch!r} (padding/std-b64/whitespace forbidden)")
        if not ("A" <= ch <= "Z" or "a" <= ch <= "z" or "0" <= ch <= "9" or ch in "-_"):
            raise ValueError(f"Non-Base64URL character {ch!r}")
    rem = len(s) % 4
    if rem == 1:
        raise ValueError("Invalid unpadded Base64URL length (mod 4 == 1)")
    padded = s + ("=" * ((4 - rem) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if b64url_encode(raw) != s:
        raise ValueError("Non-canonical Base64URL encoding (non-zero trailing pad bits)")
    return raw
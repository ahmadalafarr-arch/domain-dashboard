"""Private finance ledger for the dashboard (the repo is public, so it is stored encrypted).

- finance.enc: the ledger (CSV), encrypted with a public key (X25519 + AES-256-GCM).
- pubkey.txt: the public key (safe to publish); anyone with it can ADD encrypted updates as incoming/*.enc.
- privkey.enc: the private key, itself encrypted with DASH_PASSWORD (already a repository secret),
  so only the workflow can read the ledger. No extra secret is needed.

Updates in incoming/*.enc are CSV rows that are merged by domain: a filled cell replaces the old value,
an empty cell keeps it, and "-" clears it. Processed files are deleted.

python fin.py pack ROWS.csv incoming/NAME.enc   # encrypt an update (needs only pubkey.txt)
"""
import base64
import csv
import io
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

ROOT = Path(__file__).resolve().parent
PUB, PRIV, LEDGER, INCOMING = ROOT / "pubkey.txt", ROOT / "privkey.enc", ROOT / "finance.enc", ROOT / "incoming"
FIELDS = ["domain", "category", "status", "bought", "buy_cost", "renewal_cost", "renewals_paid", "asking",
          "offers", "best_offer", "inquiries", "sold_date", "sold_price", "venue", "notes"]


def _kdf(shared):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"dash-fin").derive(shared)


def _pwkey(salt):
    pw = os.environ["DASH_PASSWORD"]
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=250000).derive(pw.encode())


def keygen():
    """Create the key pair once (inside the workflow)."""
    k = X25519PrivateKey.generate()
    PUB.write_text(base64.b64encode(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode() + "\n")
    raw = k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    salt, iv = os.urandom(16), os.urandom(12)
    PRIV.write_bytes(b"DPK1" + salt + iv + AESGCM(_pwkey(salt)).encrypt(iv, raw, b"priv"))


def _priv():
    b = PRIV.read_bytes()
    assert b[:4] == b"DPK1"
    return X25519PrivateKey.from_private_bytes(AESGCM(_pwkey(b[4:20])).decrypt(b[20:32], b[32:], b"priv"))


def encrypt(plain: bytes) -> bytes:
    pub = X25519PublicKey.from_public_bytes(base64.b64decode(PUB.read_text().strip()))
    eph, nonce = X25519PrivateKey.generate(), os.urandom(12)
    ct = AESGCM(_kdf(eph.exchange(pub))).encrypt(nonce, plain, b"fin")
    return b"DFN1" + eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) + nonce + ct


def decrypt(raw: bytes, priv) -> bytes:
    assert raw[:4] == b"DFN1", "unknown format"
    eph = X25519PublicKey.from_public_bytes(raw[4:36])
    return AESGCM(_kdf(priv.exchange(eph))).decrypt(raw[36:48], raw[48:], b"fin")


def _rows(text):
    return [{k: (r.get(k) or "").strip() for k in FIELDS} for r in csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
            if (r.get("domain") or "").strip()]


def load():
    """Return {domain: row}. Applies incoming updates and re-encrypts the ledger. Needs DASH_PASSWORD."""
    if not os.getenv("DASH_PASSWORD"):
        return {}
    if not PRIV.exists():
        keygen()
        print("finance: new key pair created")
    priv = _priv()
    led = {}
    if LEDGER.exists():
        for r in _rows(decrypt(LEDGER.read_bytes(), priv).decode("utf-8")):
            led[r["domain"].lower()] = r
    changed = False
    for f in sorted(INCOMING.glob("*.enc")) if INCOMING.exists() else []:
        for r in _rows(decrypt(f.read_bytes(), priv).decode("utf-8")):
            d = r["domain"].lower()
            cur = led.get(d, {k: "" for k in FIELDS})
            for k, v in r.items():
                if v == "-":
                    cur[k] = ""
                elif v:
                    cur[k] = v
            cur["domain"] = d
            led[d] = cur
        f.unlink()
        changed = True
    if changed or not LEDGER.exists():
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(sorted(led.values(), key=lambda r: r["domain"]))
        LEDGER.write_bytes(encrypt(buf.getvalue().encode("utf-8")))
        print(f"finance: ledger saved ({len(led)} rows)")
    return led


if __name__ == "__main__":
    if sys.argv[1] == "pack":
        INCOMING.mkdir(exist_ok=True)
        Path(sys.argv[3]).write_bytes(encrypt(Path(sys.argv[2]).read_bytes()))
        print("ok")

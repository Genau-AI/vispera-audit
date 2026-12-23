"""Signatures, signed notes and RFC 3161 stamps."""

from __future__ import annotations

import base64
import hashlib
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CERTS = Path(__file__).resolve().parent / "certs"
TSA_ROOTS = {"freetsa": CERTS / "freetsa-cacert.pem", "digicert": CERTS / "digicert-root-g4.pem"}


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def ed25519_ok(pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def rsa_prehashed_ok(der: bytes, sig: bytes, digest: bytes) -> bool:
    """RSA PKCS#1 v1.5 over a SHA-256 digest (Rekor's hashedrekord, RSA-3072 key)."""
    try:
        key = serialization.load_der_public_key(der)
        if not isinstance(key, rsa.RSAPublicKey):
            return False
        key.verify(sig, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def rekor_sig_ok(der: bytes, sig: bytes, digest: bytes) -> bool:
    """The entry's signature, under the declared RSA-3072 key."""
    return rsa_prehashed_ok(der, sig, digest)


def note_signed_by(envelope: str, name: str, ed25519_pub: bytes) -> str | None:
    """C2SP signed note: the body if one signature line from `name` verifies with the key, else None."""
    if "\n\n" not in envelope:
        return None
    body, sigs = envelope.split("\n\n", 1)
    body += "\n"
    key_id = sha256(name.encode() + b"\n\x01" + ed25519_pub)[:4]
    for line in sigs.splitlines():
        parts = line.split(" ")
        if len(parts) != 3 or parts[0] != "—" or parts[1] != name:
            continue
        raw = base64.b64decode(parts[2])
        if raw[:4] == key_id and ed25519_ok(ed25519_pub, raw[4:], body.encode()):
            return body
    return None


_TS_LINE = re.compile(r"^Time stamp: (.+)$", re.M)


def stamp_time(tsr: bytes, blob: bytes, tsa: str) -> datetime | None:
    return stamp_check(tsr, blob, tsa)[0]


def stamp_check(tsr: bytes, blob: bytes, tsa: str) -> tuple[datetime | None, bool]:
    """(the time an RFC 3161 reply gives to SHA-256(blob), or None if it does not verify to the TSA's
    root; True if a certificate of the stamp has expired since, though it was valid at the stamp).

    The certificates are checked at the stamp's own time, not today: a stamp stays valid after
    the TSA's certificate expires, as long as it was valid when the stamp was made.
    """
    root = TSA_ROOTS[tsa]
    with tempfile.TemporaryDirectory() as d:
        reply = Path(d) / "r.tsr"
        reply.write_bytes(tsr)
        text = subprocess.run(["openssl", "ts", "-reply", "-in", str(reply), "-text"],
                              capture_output=True, text=True, check=False).stdout
        m = _TS_LINE.search(text)
        if not m:
            return None, False
        raw = m.group(1).strip()
        s = re.sub(r"\.\d+", "", raw)
        t = datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        chain = Path(d) / "chain.pem"
        token = Path(d) / "t.der"
        subprocess.run(["openssl", "ts", "-reply", "-in", str(reply), "-token_out", "-out", str(token)],
                       capture_output=True, check=False)
        certs = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-in", str(token), "-print_certs"],
                               capture_output=True, check=False).stdout
        chain.write_bytes(certs)
        args = ["openssl", "ts", "-verify", "-digest", hashlib.sha256(blob).hexdigest(), "-in", str(reply),
                "-CAfile", str(root), "-attime", str(int(t.timestamp()))]
        if certs.strip():
            args += ["-untrusted", str(chain)]
        ok = subprocess.run(args, capture_output=True, text=True, check=False)
        if "Verification: OK" not in ok.stdout + ok.stderr:
            return None, False
        today = subprocess.run([x for x in args if x != "-attime" and x != str(int(t.timestamp()))],
                               capture_output=True, text=True, check=False)
        expired = "Verification: OK" not in today.stdout + today.stderr
    return (t + timedelta(seconds=1) if s != raw else t), expired  # a fraction of a second rounds up

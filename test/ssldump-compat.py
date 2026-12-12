#!/usr/bin/env python3
"""Compare passive fingerprints with ssldump's output on a local TLS capture."""

import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import fanfp


# ssldump master 222280b, using -n -j -N. The fixture contains one local
# TLS 1.2 handshake with an RSA leaf and an EC issuer, plus one TLS 1.3 handshake.
EXPECTED = Counter([
    ("tls", "client", "55aa93a4183c478e28c6ca9fe8186930652a5df9aa9eabe8df204f62906bb125"),
    ("tls", "server", "4d9d53cfd73a72aa712bdea2b531b9f2392c060173f95fc820bb34ec158d31ab"),
    ("tls", "client", "d9747da62c22c6665b4b342cc08cfd20481aef8d2d06ee998d703cbc075b15e9"),
    ("tls", "server", "e59d193bdb1190cd4a90f7e28ce4fdfe09d2df5af08954f1930d85e652b18c42"),
    ("x509", "server", "369e3b0044c97c0416126e7d39fbcea1eeb7a7377bb4105f4a288647ec0eb12a"),
    ("x509", "server", "6450c00d82c9130fe02ba48fec47f1a7b154ce5041665c409674384ba765b12c"),
])


def extract(*flags):
    result = subprocess.run(
        [sys.executable, str(ROOT / "fanfp.py"), *flags,
         str(ROOT / "test" / "ssldump-compat.pcap")],
        capture_output=True, check=True, text=True, timeout=30,
    )
    return [json.loads(line) for line in result.stdout.splitlines()]


def main():
    try:
        fanfp.ssldump_libcrypto()
    except fanfp.SharedLibcryptoUnavailable as exc:
        print(f"Skipping ssldump TLS and certificate capture test. {exc}")
        return

    canonical = extract()
    compatibility = extract("--ssldump-compatible")
    fingerprints = Counter()
    for record in compatibility:
        protocol, role = record["protocol"], record["role"]
        if protocol not in {"tls", "x509"}:
            continue
        features = record["features"].encode("utf-8")
        digest = hashlib.sha256(features).hexdigest()
        encoded = base64.urlsafe_b64encode(features).rstrip(b"=").decode("ascii")
        assert record["fingerprint"] == f"fan1:{protocol}:{role}:passive:{encoded}:sha256:{digest}"
        fingerprints[protocol, role, digest] += 1
    assert fingerprints == EXPECTED, fingerprints

    canonical_certificates = [r for r in canonical if r["protocol"] == "x509"]
    assert len(canonical_certificates) == 2, canonical_certificates
    for index, certificate in enumerate(canonical_certificates):
        assert f"x509|server|idx={index}|ver=3|" in certificate["features"]
    for record in canonical:
        if record["protocol"] == "tls":
            assert (record["protocol"], record["role"], record["sha256"]) not in EXPECTED
    assert [r for r in canonical if r["protocol"] == "tcpip"] == [
        r for r in compatibility if r["protocol"] == "tcpip"
    ]


if __name__ == "__main__":
    main()

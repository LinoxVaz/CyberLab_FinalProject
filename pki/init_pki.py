"""init-pki: generate the CA and every identity for one run (spec §5.2).

Layout written under ``out_dir``:

    ca-private/{ca.crt, ca.key}            CA material; mounted into no container
    <container>/<logical_id>/ca.crt        CA certificate (trust anchor)
    <container>/<logical_id>/tls.{crt,key} ECDSA P-256 mTLS identity, CN = logical_id
    <container>/<logical_id>/sign.{crt,key} Ed25519 message-signing key + CA-issued cert
    <container>/<logical_id>/wrap.{key,pub} X25519 key-wrapping key pair
    public/<logical_id>/{sign.crt, wrap.pub} public material only (for the registry)

The broker identity gets only ca.crt + tls.{crt,key}. Each container mounts only its
own ``<container>/`` directory, so isolation comes from mount scope; files are 0644 so
that non-root container users (e.g. mosquitto) can read their own mounted key.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SERVICE_CONTAINERS = ("mosquitto", "registry", "gk-server", "abe-authority", "kas")
CLIENT_CONTAINERS = ("publisher", "sub-revoked", "sub-unauthorized", "sub-topicbind", "rogue",
                     "archive", "late-joiner")
BROKER = "mosquitto"
POOL = "sub-authorized"
VALIDITY = dt.timedelta(days=30)


def identities(n_subscribers: int) -> dict[str, list[str]]:
    ids = {name: [name] for name in SERVICE_CONTAINERS + CLIENT_CONTAINERS}
    ids[POOL] = [f"{POOL}-{i}" for i in range(n_subscribers)]
    return ids


def _pem_private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)
    path.write_bytes(data)
    os.chmod(path, 0o644)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(now: dt.datetime) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = _name("ZTT Test CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + VALIDITY)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue(ca_key, ca_cert: x509.Certificate, cn: str, public_key, now: dt.datetime,
           san_dns: str | None, tls: bool) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn)).issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + VALIDITY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if san_dns:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san_dns)]),
                                        critical=False)
    if tls:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False)
    return builder.sign(ca_key, hashes.SHA256())


def generate(out_dir: Path, n_subscribers: int) -> None:
    out_dir = Path(out_dir)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key, ca_cert = _make_ca(now)
    ca_pem = _pem_cert(ca_cert)
    _write(out_dir / "ca-private" / "ca.key", _pem_private(ca_key))
    _write(out_dir / "ca-private" / "ca.crt", ca_pem)

    for container, logical_ids in identities(n_subscribers).items():
        for lid in logical_ids:
            d = out_dir / container / lid
            _write(d / "ca.crt", ca_pem)
            tls_key = ec.generate_private_key(ec.SECP256R1())
            tls_cert = _issue(ca_key, ca_cert, lid, tls_key.public_key(), now, container, tls=True)
            _write(d / "tls.key", _pem_private(tls_key))
            _write(d / "tls.crt", _pem_cert(tls_cert))
            if container == BROKER:
                continue

            sign_key = Ed25519PrivateKey.generate()
            sign_cert = _issue(ca_key, ca_cert, lid, sign_key.public_key(), now, None, tls=False)
            wrap_key = X25519PrivateKey.generate()
            wrap_pub = wrap_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            _write(d / "sign.key", _pem_private(sign_key))
            _write(d / "sign.crt", _pem_cert(sign_cert))
            _write(d / "wrap.key", _pem_private(wrap_key))
            _write(d / "wrap.pub", wrap_pub)
            _write(out_dir / "public" / lid / "sign.crt", _pem_cert(sign_cert))
            _write(out_dir / "public" / lid / "wrap.pub", wrap_pub)


def main(argv: list[str] | None = None) -> None:
    from common.config import load_config

    ap = argparse.ArgumentParser(description="Generate the testbed PKI for one run")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--config", type=Path, required=True)
    args = ap.parse_args(argv)
    generate(args.out, load_config(args.config).n_subscribers)


if __name__ == "__main__":
    main()

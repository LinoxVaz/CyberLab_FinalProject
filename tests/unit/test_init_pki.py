from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from pki.init_pki import generate, identities

N = 3


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("pki")
    generate(out, N)
    return out


def _cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def test_identities_map():
    ids = identities(2)
    assert ids["sub-authorized"] == ["sub-authorized-0", "sub-authorized-1"]
    for name in ("mosquitto", "registry", "gk-server", "abe-authority", "kas", "publisher",
                 "sub-revoked", "sub-unauthorized", "sub-topicbind", "rogue", "archive", "late-joiner"):
        assert ids[name] == [name]


def test_all_identities_created(pki):
    for container, logical_ids in identities(N).items():
        for lid in logical_ids:
            d = pki / container / lid
            assert (d / "tls.crt").is_file() and (d / "tls.key").is_file() and (d / "ca.crt").is_file()
    assert len(list((pki / "sub-authorized").iterdir())) == N


def test_certs_chain_to_ca(pki):
    ca = _cert(pki / "ca-private" / "ca.crt")
    ca_pub = ca.public_key()
    for crt in list(pki.glob("*/*/tls.crt")) + list(pki.glob("*/*/sign.crt")):
        if crt.parts[-3] == "public":
            continue
        cert = _cert(crt)
        assert cert.issuer == ca.subject
        ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


def test_cn_and_san(pki):
    cert = _cert(pki / "sub-authorized" / "sub-authorized-1" / "tls.crt")
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    assert cn == "sub-authorized-1"
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "sub-authorized" in san.get_values_for_type(x509.DNSName)


def test_mosquitto_has_server_san_and_no_extra_keys(pki):
    d = pki / "mosquitto" / "mosquitto"
    san = _cert(d / "tls.crt").extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "mosquitto" in san.get_values_for_type(x509.DNSName)
    assert sorted(p.name for p in d.iterdir()) == ["ca.crt", "tls.crt", "tls.key"]


def test_sign_and_wrap_key_types(pki):
    d = pki / "publisher" / "publisher"
    sign_key = load_pem_private_key((d / "sign.key").read_bytes(), None)
    wrap_key = load_pem_private_key((d / "wrap.key").read_bytes(), None)
    assert isinstance(sign_key, Ed25519PrivateKey)
    assert isinstance(wrap_key, X25519PrivateKey)
    assert _cert(d / "sign.crt").public_key().public_bytes_raw() == sign_key.public_key().public_bytes_raw()
    assert isinstance(load_pem_private_key((d / "tls.key").read_bytes(), None), ec.EllipticCurvePrivateKey)


def test_ca_key_only_in_ca_private(pki):
    ca_key = (pki / "ca-private" / "ca.key").read_bytes()
    others = [p for p in pki.rglob("*") if p.is_file() and "ca-private" not in p.parts]
    assert others and all(p.read_bytes() != ca_key for p in others)


def test_public_dir_has_no_private_keys(pki):
    files = [p for p in (pki / "public").rglob("*") if p.is_file()]
    assert sorted({p.name for p in files}) == ["sign.crt", "wrap.pub"]
    assert all(b"PRIVATE KEY" not in p.read_bytes() for p in files)
    assert (pki / "public" / "sub-authorized-2" / "wrap.pub").is_file()

"""Driver catalog (.cat) signer parsing. Fixtures are built here with self-signed certificates - no vendor files."""
import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from app import analysis


def _cert(org: str, cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org), x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    return cert, key


# --- minimal DER encoder to build a catalog-shaped SignedData (CTL content + nested signature)
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    return bytes([tag]) + _len(len(body)) + body


def seq(*p): return tlv(0x30, *p)
def set_(*p): return tlv(0x31, *p)
def octets(b): return tlv(0x04, b)
def integer(v): return tlv(0x02, v.to_bytes((v.bit_length() + 8) // 8, "big"))


def oid(dotted: str) -> bytes:
    nums = [int(x) for x in dotted.split(".")]
    out = bytes([40 * nums[0] + nums[1]])
    for n in nums[2:]:
        chunk = [n & 0x7F]
        while n := n >> 7:
            chunk.insert(0, 0x80 | (n & 0x7F))
        out += bytes(chunk)
    return tlv(0x06, out)


def name_value(name: str, value: str) -> bytes:
    return seq(tlv(0x1E, name.encode("utf-16-be")), integer(0x10010001), octets((value + "\0").encode("utf-16-le")))


SHA256 = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05))


def signed_data(content_type: str, content: bytes, cert, unsigned_attrs: bytes = b"") -> bytes:
    der = cert.public_bytes(serialization.Encoding.DER)
    signer_info = seq(
        integer(1),
        seq(cert.issuer.public_bytes(), integer(cert.serial_number)),
        SHA256,
        seq(oid("1.2.840.10045.4.3.2")),
        octets(b"\x00" * 8),  # signature bytes are not checked statically
        tlv(0xA1, unsigned_attrs) if unsigned_attrs else b"",
    )
    sd = seq(integer(1), set_(SHA256), seq(oid(content_type), tlv(0xA0, content)), tlv(0xA0, der), set_(signer_info))
    return seq(oid(analysis.OID_SIGNED_DATA), tlv(0xA0, sd))


def catalog_ctl(*files: str) -> bytes:
    member_attr = lambda f: seq(oid(analysis.OID_CAT_NAMEVALUE), set_(name_value("File", f)))  # noqa: E731
    subjects = seq(*(seq(octets(bytes([i]) * 20), set_(member_attr(f))) for i, f in enumerate(files)))
    extensions = tlv(0xA0, seq(seq(oid(analysis.OID_CAT_NAMEVALUE), octets(name_value("OS", "_v100_X64")))))
    return seq(
        seq(oid("1.3.6.1.4.1.311.12.1.1")),  # subjectUsage: catalog list
        octets(b"\x01" * 16),
        tlv(0x17, b"261202120000Z"),
        seq(oid("1.3.6.1.4.1.311.12.1.2"), tlv(0x05)),
        subjects,
        extensions,
    )


# --------------------------------------------------------------------------- tests
def test_vendor_only_catalog_from_cryptography(tmp_path: Path):
    cert, key = _cert("Contoso Printers AG", "Contoso Printers AG")
    der = (pkcs7.PKCS7SignatureBuilder().set_data(b"catalog body").add_signer(cert, key, hashes.SHA256())
           .sign(serialization.Encoding.DER, []))
    cat = tmp_path / "contoso.cat"
    cat.write_bytes(der)

    assert analysis.detect_kind(cat) == "catalog"
    info = analysis.analyze_file(cat, tmp_path)["catalog"]
    assert info["whql_signed"] is False
    assert info["signer"] == "Contoso Printers AG"
    (signer,) = info["signers"]
    assert signer["thumbprint_sha1"] == cert.fingerprint(hashes.SHA1()).hex().upper()
    assert signer["nested"] is False and signer["microsoft"] is False
    assert "TrustedPublisher" in info["install_hint"]


def test_catalog_members_and_nested_microsoft_signature(tmp_path: Path):
    vendor, _ = _cert("Contoso Printers AG", "Contoso Printers AG")
    ms, _ = _cert("Microsoft Corporation", "Microsoft Windows Hardware Compatibility Publisher")
    ctl = catalog_ctl("contoso.inf", "contoso64.dll", "CONTOSO_PCL.INF")
    nested = signed_data(analysis.OID_CTL, ctl, ms)
    unsigned = seq(oid(analysis.OID_NESTED_SIGNATURE), set_(nested)) + seq(oid(analysis.OID_RFC3161_TIMESTAMP), set_(seq()))
    cat = tmp_path / "contoso.cat"
    cat.write_bytes(signed_data(analysis.OID_CTL, ctl, vendor, unsigned))

    info = analysis.catalog_info(cat)
    assert info["signer"] == "Contoso Printers AG"
    assert info["whql_signed"] is True
    assert [(s["common_name"], s["nested"]) for s in info["signers"]] == [
        ("Contoso Printers AG", False), ("Microsoft Windows Hardware Compatibility Publisher", True)]
    assert info["signers"][0]["timestamped"] is True
    assert info["member_count"] == 3
    assert info["inf_files"] == ["CONTOSO_PCL.INF", "contoso.inf"]
    assert info["files"] == ["contoso.inf", "contoso64.dll", "CONTOSO_PCL.INF"]
    assert info["attributes"] == {"OS": "_v100_X64"}


def test_vendor_only_catalog_with_members(tmp_path: Path):
    vendor, _ = _cert("Contoso Printers AG", "Contoso Printers AG")
    cat = tmp_path / "contoso.cat"
    cat.write_bytes(signed_data(analysis.OID_CTL, catalog_ctl("contoso.inf"), vendor))
    info = analysis.catalog_info(cat)
    assert info["whql_signed"] is False and info["inf_files"] == ["contoso.inf"]


def test_microsoft_name_needs_microsoft_issuer(tmp_path: Path):
    # a vendor-issued cert that only borrows the Microsoft CN must not count as WHQL
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Microsoft Corporation"),
                                     x509.NameAttribute(NameOID.COMMON_NAME, "Microsoft Windows Hardware Compatibility Publisher")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Contoso CA")]))
            .public_key(key.public_key()).serial_number(7).not_valid_before(now)
            .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    cat = tmp_path / "x.cat"
    cat.write_bytes(signed_data(analysis.OID_CTL, catalog_ctl("x.inf"), cert))
    assert analysis.catalog_info(cat)["whql_signed"] is False


def test_broken_catalog_does_not_crash(tmp_path: Path):
    cat = tmp_path / "broken.cat"
    cat.write_bytes(b"\x30\x82\x10\x00garbage")
    entry = analysis.analyze_file(cat, tmp_path)
    assert entry["kind"] == "catalog" and "analysis_error" in entry

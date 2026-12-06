"""HTTPS for the web UI: a self-signed certificate that the app creates and renews itself, or your own files.

Modes (env TLS):
- self-signed (default): DATA_DIR/tls/cert.pem + key.pem, valid for 2 years, renewed 30 days before it expires
  (and when TLS_HOSTNAMES changes). The key is kept across renewals.
- files: TLS_CERT_FILE and TLS_KEY_FILE (e.g. from your CA or a reverse proxy's ACME client), reloaded when they change.
- off: plain HTTP, for running behind a reverse proxy that terminates TLS.

The running server keeps one SSLContext; a renewed certificate is loaded into it, so new connections get it
without a restart.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import logging
import os
import ssl
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

log = logging.getLogger("intune-packager.tls")

VALID_DAYS = 730  # 2 years (Apple accepts at most 825 days for TLS server certificates)
RENEW_DAYS = 30
CHECK_SECONDS = 6 * 3600


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def default_hostnames(extra: str | None = None) -> list[str]:
    """TLS_HOSTNAMES (comma separated: the names and IPs the UI is opened with) first, then localhost and loopback.
    Not the machine name: in Docker it changes with every new container and would force a new certificate."""
    names: list[str] = []
    for item in (extra or "").replace(";", ",").split(","):
        item = item.strip()
        if item and item not in names:
            names.append(item)
    for item in ("localhost", "127.0.0.1", "::1"):
        if item not in names:
            names.append(item)
    return names


def _san(hostnames: list[str]) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = []
    for name in hostnames:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    return x509.SubjectAlternativeName(entries)


def _san_set(cert: x509.Certificate) -> set[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return set()
    return {str(v) for v in san.get_values_for_type(x509.DNSName)} | {
        str(v) for v in san.get_values_for_type(x509.IPAddress)}


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def load_cert(path: Path) -> x509.Certificate | None:
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except (OSError, ValueError):
        return None


def needs_renewal(cert: x509.Certificate | None, hostnames: list[str], now: dt.datetime | None = None) -> str | None:
    """Why the certificate must be (re)created, or None."""
    if cert is None:
        return "no certificate yet"
    now = now or _now()
    left = cert.not_valid_after_utc - now
    if left < dt.timedelta(days=RENEW_DAYS):
        return f"it expires on {cert.not_valid_after_utc:%Y-%m-%d}"
    if _san_set(cert) != {str(ipaddress.ip_address(h)) if _is_ip(h) else h for h in hostnames}:
        return "the host names changed"
    return None


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def create_self_signed(cert_path: Path, key_path: Path, hostnames: list[str], now: dt.datetime | None = None) -> x509.Certificate:
    """Write a new self-signed certificate (2 years). Reuses the existing key, creates one (EC P-256) if missing."""
    now = now or _now()
    key = None
    if key_path.exists():
        try:
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        except (OSError, ValueError, TypeError):
            key = None
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        key = ec.generate_private_key(ec.SECP256R1())
        _write(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()), private=True)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0] if hostnames else "localhost"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Intune Packager (self-signed)")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=VALID_DAYS))
        .add_extension(_san(hostnames), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _write(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return cert


def _write(path: Path, data: bytes, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


@dataclass
class Tls:
    """The certificate of the running server: creates/renews it and loads changes into the live SSLContext."""

    mode: str  # self-signed | files
    cert_path: Path
    key_path: Path
    hostnames: list[str] = field(default_factory=list)
    context: ssl.SSLContext | None = None
    _stamp: tuple = ()

    @classmethod
    def from_env(cls, data_dir: Path) -> "Tls | None":
        mode = (os.environ.get("TLS") or "self-signed").strip().lower()
        if mode in ("off", "false", "0", "no", "http"):
            return None
        cert_file, key_file = os.environ.get("TLS_CERT_FILE"), os.environ.get("TLS_KEY_FILE")
        if cert_file or key_file or mode == "files":
            if not (cert_file and key_file):
                raise SystemExit("TLS_CERT_FILE and TLS_KEY_FILE must both be set")
            return cls("files", Path(cert_file), Path(key_file))
        if mode not in ("self-signed", "selfsigned", "auto", "on", "true", "1"):
            raise SystemExit(f"Unknown TLS mode {mode!r} (self-signed, files or off)")
        tls_dir = data_dir / "tls"
        return cls("self-signed", tls_dir / "cert.pem", tls_dir / "key.pem",
                   default_hostnames(os.environ.get("TLS_HOSTNAMES")))

    def ensure(self, now: dt.datetime | None = None) -> bool:
        """Create or renew the self-signed certificate if needed. True when the files changed."""
        if self.mode != "self-signed":
            return False
        reason = needs_renewal(load_cert(self.cert_path), self.hostnames, now)
        if not reason:
            return False
        cert = create_self_signed(self.cert_path, self.key_path, self.hostnames, now)
        log.info("Created a self-signed certificate (%s): valid until %s, names %s, SHA-256 %s", reason,
                 f"{cert.not_valid_after_utc:%Y-%m-%d}", ", ".join(self.hostnames), fingerprint(cert))
        return True

    def _file_stamp(self) -> tuple:
        try:
            return tuple((p.stat().st_mtime_ns, p.stat().st_size) for p in (self.cert_path, self.key_path))
        except OSError:
            return ()

    def build_context(self) -> ssl.SSLContext:
        self.ensure()
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cert_path, self.key_path)
        self.context = ctx
        self._stamp = self._file_stamp()
        cert = load_cert(self.cert_path)
        if cert is not None:
            log.info("HTTPS with %s certificate, valid until %s, SHA-256 %s",
                     "a self-signed" if self.mode == "self-signed" else "the configured",
                     f"{cert.not_valid_after_utc:%Y-%m-%d}", fingerprint(cert))
        return ctx

    def refresh(self, now: dt.datetime | None = None) -> bool:
        """Renew if due and load changed files into the running context. True when a new certificate is live."""
        self.ensure(now)
        stamp = self._file_stamp()
        if not self.context or not stamp or stamp == self._stamp:
            return False
        try:
            self.context.load_cert_chain(self.cert_path, self.key_path)
        except (OSError, ssl.SSLError) as exc:
            log.error("Could not load the new certificate, keeping the old one: %s", exc)
            return False
        self._stamp = stamp
        cert = load_cert(self.cert_path)
        log.info("Loaded the new certificate (valid until %s)", f"{cert.not_valid_after_utc:%Y-%m-%d}" if cert else "?")
        return True

    async def keep_fresh(self, interval: float = CHECK_SECONDS) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                await asyncio.to_thread(self.ensure)  # key and certificate work off the event loop
                self.refresh()  # loads into the live context on the server's thread
            except Exception:  # noqa: BLE001 - never stop the server over a renewal problem
                log.exception("Certificate check failed")

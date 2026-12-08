"""list-server-certificates-path-scoped-marker-walk."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "list-server-certificates-path-scoped-marker-walk"
GROUP = "pagination"
SERVICES = ["iam"]

_SERVER_CERT_ARN = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:server-certificate/.+$")
_SERVER_CERT_ID = re.compile(r"^[A-Z0-9]{16,128}$")


def _gone_ok(undo):
    """A cleanup that treats only NoSuchEntity as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _cert_and_key(host: str) -> tuple[str, str]:
    """A matching self-signed certificate and unencrypted RSA key, both PEM, valid for one day."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key_pem


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListServerCertificates under a path holding two certificates, at MaxItems=1, pages one
    certificate at a time through Marker and returns each certificate under that path exactly once,
    never one uploaded under a sibling path.
    """
    iam = ctx.client("iam")
    path = f"/{ctx.unique_name('sim2real-srvpg-')}/"
    sibling = f"/{ctx.unique_name('sim2real-srvside-')}/"
    wanted = {}
    outside = None
    for label, where in (("one", path), ("two", path), ("side", sibling)):
        name = ctx.unique_name(f"sim2real-srv{label}-")
        body, key = _cert_and_key(f"{label}.example.com")
        meta = iam.upload_server_certificate(
            Path=where, ServerCertificateName=name, CertificateBody=body, PrivateKey=key,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ServerCertificateMetadata"]
        ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_server_certificate(ServerCertificateName=n)))
        assert _SERVER_CERT_ARN.match(meta["Arn"]), f"upload returned an Arn of unexpected shape: {meta['Arn']!r}"
        assert _SERVER_CERT_ID.match(meta["ServerCertificateId"]), (
            f"upload returned an id of unexpected shape: {meta['ServerCertificateId']!r}"
        )
        assert meta["Path"] == where, f"upload stored Path {meta['Path']!r}, expected {where!r}"
        if where == path:
            wanted[name] = meta["ServerCertificateId"]
        else:
            outside = name

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        side = iam.list_server_certificates(PathPrefix=sibling)["ServerCertificateMetadataList"]
        rows = iam.list_server_certificates(PathPrefix=path)["ServerCertificateMetadataList"]
        if [r["ServerCertificateName"] for r in side] == [outside] and len(rows) >= len(wanted):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"unpaged listings never settled: {len(side)} rows under the sibling path, {len(rows)} under the scoped one"
            )
        time.sleep(1)
    unpaged = {r["ServerCertificateName"] for r in rows}
    assert outside not in unpaged, "an unpaged PathPrefix listing returned the certificate under the sibling path"
    assert unpaged == set(wanted), f"an unpaged PathPrefix listing named {sorted(unpaged)}, expected {sorted(wanted)}"

    first = iam.list_server_certificates(PathPrefix=path, MaxItems=1)
    rows = first["ServerCertificateMetadataList"]
    assert len(rows) == 1, f"a truncated MaxItems=1 page returned {len(rows)} certificates"
    assert first["IsTruncated"] is True, f"first page over two certificates was not truncated: {first['IsTruncated']!r}"
    assert first.get("Marker"), "a truncated first page carried no Marker"

    listed = list(rows)
    marker = first["Marker"]
    pages = 1
    while True:
        page = iam.list_server_certificates(PathPrefix=path, MaxItems=1, Marker=marker)
        pages += 1
        rows = page["ServerCertificateMetadataList"]
        if page["IsTruncated"]:
            assert len(rows) == 1, f"truncated page {pages} held {len(rows)} certificates at MaxItems=1"
        else:
            assert len(rows) <= 1, f"last page {pages} held {len(rows)} certificates at MaxItems=1"
        listed.extend(rows)
        if not page["IsTruncated"]:
            assert "Marker" not in page, "the last page still carried a Marker"
            break
        assert page.get("Marker"), f"truncated page {pages} carried no Marker"
        marker = page["Marker"]
        assert pages < 6, f"two certificates at MaxItems=1 still truncated after {pages} pages"

    names = [r["ServerCertificateName"] for r in listed]
    assert outside not in names, "a paged PathPrefix listing returned the certificate under the sibling path"
    assert len(names) == len(set(names)), f"a certificate appeared on more than one page: {names!r}"
    assert set(names) == set(wanted), f"the pages named {sorted(names)}, expected {sorted(wanted)}"
    for row in listed:
        name = row["ServerCertificateName"]
        assert row["ServerCertificateId"] == wanted[name], f"{name!r} paged with a different id than its upload"
        assert row["Path"] == path, f"{name!r} paged with Path {row['Path']!r}, expected {path!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

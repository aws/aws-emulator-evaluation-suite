"""list-signing-certificates-max-items-one-marker-walk."""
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

CHECK = "list-signing-certificates-max-items-one-marker-walk"
GROUP = "pagination"
SERVICES = ["iam"]

_USER_ARN = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:user/.+$")
_CERT_ID = re.compile(r"^[A-Z0-9]{24,128}$")


def _gone_ok(undo):
    """A cleanup that treats only NoSuchEntity as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _self_signed_pem(common_name: str) -> str:
    """A one-day self-signed RSA certificate, PEM-encoded, for the given subject CN."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListSigningCertificates at MaxItems=1 for a user holding two certificates returns one per
    page with a Marker that continues the listing, and the walk yields each CertificateId once.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-sigpg-")
    created = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_user(UserName=user)))
    assert _USER_ARN.match(created["Arn"]), f"CreateUser returned an Arn of unexpected shape: {created['Arn']!r}"

    wanted = set()
    for label in ("alpha", "beta"):
        uploaded = iam.upload_signing_certificate(
            UserName=user, CertificateBody=_self_signed_pem(f"{label}.example.com")
        )["Certificate"]
        cert_id = uploaded["CertificateId"]
        ctx.on_cleanup(_gone_ok(
            lambda c=cert_id: iam.delete_signing_certificate(UserName=user, CertificateId=c)
        ))
        assert _CERT_ID.match(cert_id), f"UploadSigningCertificate returned an id of unexpected shape: {cert_id!r}"
        assert uploaded["Status"] == "Active", f"a new signing certificate was {uploaded['Status']!r}, not Active"
        wanted.add(cert_id)
    assert len(wanted) == 2, f"two uploads returned {len(wanted)} distinct certificate ids"

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        ids = {c["CertificateId"] for c in iam.list_signing_certificates(UserName=user)["Certificates"]}
        if ids == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged listing never showed both uploads; it held {len(ids)} ids")
        time.sleep(1)

    first = iam.list_signing_certificates(UserName=user, MaxItems=1)
    assert len(first["Certificates"]) == 1, f"a truncated MaxItems=1 page returned {len(first['Certificates'])} certificates"
    assert first["IsTruncated"] is True, f"first page over two certificates was not truncated: {first['IsTruncated']!r}"
    assert first.get("Marker"), "a truncated first page carried no Marker"

    listed = [c["CertificateId"] for c in first["Certificates"]]
    owners = {c["UserName"] for c in first["Certificates"]}
    marker = first["Marker"]
    pages = 1
    while True:
        page = iam.list_signing_certificates(UserName=user, MaxItems=1, Marker=marker)
        pages += 1
        held = len(page["Certificates"])
        if page["IsTruncated"]:
            assert held == 1, f"truncated page {pages} held {held} certificates at MaxItems=1"
        else:
            assert held <= 1, f"last page {pages} held {held} certificates at MaxItems=1"
        listed.extend(c["CertificateId"] for c in page["Certificates"])
        owners.update(c["UserName"] for c in page["Certificates"])
        if not page["IsTruncated"]:
            assert "Marker" not in page, "the last page still carried a Marker"
            break
        assert page.get("Marker"), f"truncated page {pages} carried no Marker"
        marker = page["Marker"]
        assert pages < 6, f"two certificates at MaxItems=1 still truncated after {pages} pages"

    assert len(listed) == len(set(listed)), f"a certificate appeared on more than one page ({len(listed)} rows)"
    assert set(listed) == wanted, f"the pages held {len(set(listed) & wanted)} of the 2 uploaded ids plus {len(set(listed) - wanted)} others"
    assert owners == {user}, f"paged certificates named {len(owners)} owners, expected only the listed user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

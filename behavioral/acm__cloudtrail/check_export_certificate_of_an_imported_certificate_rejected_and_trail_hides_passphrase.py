"""export-certificate-of-an-imported-certificate-rejected-and-trail-hides-passphrase."""
from __future__ import annotations

import base64
import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-certificate-of-an-imported-certificate-rejected-and-trail-hides-passphrase"
GROUP = "audit-trail"
SERVICES = ["acm", "cloudtrail"]

# Event history shows a management event within about 15 minutes of the call.
_LOOKUP_DEADLINE_S = 1200.0
# A passphrase ACM accepts: printable ASCII without '#', '$' or '%'.
_PASSPHRASE = "Trail-Audit-Phrase-42!"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _self_signed(cn: str) -> tuple[bytes, bytes]:
    """A self-signed RSA-2048 certificate for ``cn`` and its unencrypted PKCS#8 key, PEM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    issued = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(issued)
        .not_valid_after(issued + datetime.timedelta(days=14))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    return cert.public_bytes(pem), key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _export_records(ct, cert_arn: str, since) -> list[dict]:
    """ExportCertificate records since ``since`` whose request named ``cert_arn``."""
    hits = []
    for page in ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ExportCertificate"}],
        StartTime=since,
    ):
        for item in page["Events"]:
            rec = json.loads(item["CloudTrailEvent"])
            if (rec.get("requestParameters") or {}).get("certificateArn") == cert_arn:
                hits.append(rec)
    return hits


def _first_export_record(ctx, ct, cert_arn: str, since) -> list[dict]:
    """Read event history, backing off, until the export attempt is recorded; raise if it never is."""
    left = ctx.time_left()
    limit = _LOOKUP_DEADLINE_S if left is None else max(30.0, min(_LOOKUP_DEADLINE_S, left - 60.0))
    stop = time.monotonic() + limit
    wait = 2.0
    while True:
        hits = _export_records(ct, cert_arn, since)
        if hits:
            return hits
        if time.monotonic() > stop:
            raise AssertionError(
                f"the refused ExportCertificate was not in CloudTrail event history after {limit:.0f}s"
            )
        time.sleep(wait)
        wait = min(wait * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ExportCertificate of an imported certificate is refused, and CloudTrail records the attempt with
    its errorCode and the certificateArn while the passphrase is masked and appears nowhere in it.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-supported-actions-in-cloudtrail.html
    """
    acm = ctx.client("acm")
    ct = ctx.client("cloudtrail")
    cn = f"{ctx.unique_name('sim2real-xsvc-exp-').lower()}.example.net"
    cert, key = _self_signed(cn)

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = acm.import_certificate(
        Certificate=cert, PrivateKey=key, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    pattern = rf"arn:aws[\w-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, arn), f"ImportCertificate returned an ARN of unexpected shape {arn!r}"

    # The certificate exists and serves: the refusal below is about exportability alone.
    served = acm.get_certificate(CertificateArn=arn)["Certificate"]
    assert "".join(served.split()) == "".join(cert.decode().split()), "GetCertificate served another body"

    got = _denial(lambda: acm.export_certificate(CertificateArn=arn, Passphrase=_PASSPHRASE.encode()))
    assert got == ("ValidationException", f"Certificate ARN: {arn} is not an export enabled certificate"), (
        f"ExportCertificate of an imported certificate answered {got!r}"
    )
    detail = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert detail.get("Type") == "IMPORTED", f"certificate Type was {detail.get('Type')!r}"

    hits = _first_export_record(ctx, ct, arn, since)
    assert len(hits) == 1, f"expected one ExportCertificate record for the ARN, found {len(hits)}"
    rec = hits[0]
    text = json.dumps(rec, default=str)
    raw = _PASSPHRASE.encode()
    forms = {
        "clear": _PASSPHRASE,
        "base64": base64.b64encode(raw).decode(),
        "url-safe base64": base64.urlsafe_b64encode(raw).decode(),
        "hex": raw.hex(),
    }
    for form, value in forms.items():
        assert value not in text, f"the CloudTrail record holds the passphrase in {form} form"
    params = rec.get("requestParameters") or {}
    assert params.get("passphrase") == "HIDDEN_DUE_TO_SECURITY_REASONS", (
        f"requestParameters.passphrase was {params.get('passphrase')!r}"
    )
    assert set(params) == {"certificateArn", "passphrase"}, f"requestParameters keys were {sorted(params)}"
    assert rec.get("eventSource") == "acm.amazonaws.com", f"eventSource was {rec.get('eventSource')!r}"
    assert rec.get("errorCode") == "ValidationException", f"errorCode was {rec.get('errorCode')!r}"
    assert rec.get("errorMessage") == got[1], f"errorMessage was {rec.get('errorMessage')!r}"
    assert rec.get("responseElements") is None, "the refused export recorded responseElements"
    assert rec.get("readOnly") is False, f"readOnly was {rec.get('readOnly')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

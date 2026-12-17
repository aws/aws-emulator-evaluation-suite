"""import-certificate-event-withholds-the-private-key."""
from __future__ import annotations

import base64
import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "import-certificate-event-withholds-the-private-key"
GROUP = "audit-trail"
SERVICES = ["acm", "cloudtrail"]

# CloudTrail event history receives a management event within about 15 minutes.
_HISTORY_BUDGET_S = 1200.0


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


def _p384_pair(dns: str) -> tuple[bytes, bytes, bytes]:
    """(certificate PEM, key PEM, key DER) of a self-signed P-384 certificate for ``dns``."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    begin = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    key = ec.generate_private_key(ec.SECP384R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(who)
        .issuer_name(who)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begin)
        .not_valid_after(begin + datetime.timedelta(days=10))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
        .sign(key, hashes.SHA384())
    )
    pkcs8 = serialization.PrivateFormat.PKCS8
    none = serialization.NoEncryption()
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, pkcs8, none),
        key.private_bytes(serialization.Encoding.DER, pkcs8, none),
    )


def _import_records(ct, cert_arn: str, since) -> list[dict]:
    """ImportCertificate records since ``since`` whose response named ``cert_arn``."""
    seen = []
    for page in ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ImportCertificate"}],
        StartTime=since,
    ):
        for entry in page["Events"]:
            rec = json.loads(entry["CloudTrailEvent"])
            if (rec.get("responseElements") or {}).get("certificateArn") == cert_arn:
                seen.append(rec)
    return seen


def _await_import(ctx, ct, cert_arn: str, since) -> list[dict]:
    """Event history read with backoff until the import is recorded; raises when the budget ends."""
    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(30.0, min(_HISTORY_BUDGET_S, left - 60.0))
    give_up = time.monotonic() + budget
    nap = 2.0
    while True:
        seen = _import_records(ct, cert_arn, since)
        if seen:
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"no ImportCertificate record for the new ARN within {budget:.0f}s")
        time.sleep(nap)
        nap = min(nap * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """CloudTrail records ImportCertificate with the new certificateArn in responseElements, and the
    record holds the imported private key in no form: neither its PEM text nor its base64 DER.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-supported-actions-in-cloudtrail.html
    """
    acm = ctx.client("acm")
    ct = ctx.client("cloudtrail")
    dns = f"{ctx.unique_name('sim2real-xsvc-imp-').lower()}.example.com"
    cert, key_pem, key_der = _p384_pair(dns)

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = acm.import_certificate(
        Certificate=cert, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    form = rf"arn:aws[\w-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(form, arn), f"ImportCertificate returned an ARN of unexpected shape {arn!r}"
    described = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert described.get("KeyAlgorithm") == "EC-secp384r1", (
        f"DescribeCertificate KeyAlgorithm was {described.get('KeyAlgorithm')!r}, expected EC-secp384r1"
    )

    seen = _await_import(ctx, ct, arn, since)
    assert len(seen) == 1, f"expected one ImportCertificate record for the ARN, found {len(seen)}"
    rec = seen[0]
    text = json.dumps(rec, default=str)
    der_b64 = base64.b64encode(key_der).decode()
    pem_lines = [ln for ln in key_pem.decode().splitlines() if ln and not ln.startswith("-----")]
    assert der_b64 not in text and not any(ln in text for ln in pem_lines), (
        "the ImportCertificate record holds the private key"
    )
    params = rec.get("requestParameters") or {}
    assert "privateKey" in params, f"requestParameters keys were {sorted(params)}"
    assert params["privateKey"] == "HIDDEN_DUE_TO_SECURITY_REASONS", (
        f"requestParameters.privateKey was {repr(params['privateKey'])[:200]}"
    )
    assert rec.get("responseElements") == {"certificateArn": arn}, (
        f"responseElements were {repr(rec.get('responseElements'))[:200]}"
    )
    assert rec.get("eventSource") == "acm.amazonaws.com", f"eventSource was {rec.get('eventSource')!r}"
    assert rec.get("readOnly") is False, f"readOnly was {rec.get('readOnly')!r}"
    assert "errorCode" not in rec, f"the accepted import carried errorCode {rec.get('errorCode')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

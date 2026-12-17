"""get-certificate-event-names-the-requested-certificate-arn."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-certificate-event-names-the-requested-certificate-arn"
GROUP = "audit-trail"
SERVICES = ["acm", "cloudtrail"]

# CloudTrail delivers a management event to event history within about 15 minutes.
_TRAIL_BUDGET_S = 1200.0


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


def _ca_signed_leaf(host: str) -> tuple[bytes, bytes, bytes]:
    """A P-256 leaf for ``host`` signed by a throwaway CA: (leaf PEM, leaf key PEM, CA PEM)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "audit trail test root")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=20))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pem = serialization.Encoding.PEM
    return leaf.public_bytes(pem), key_pem, ca.public_bytes(pem)


def _events_for(ct, event_name: str, cert_arn: str, since) -> list[dict]:
    """Every ``event_name`` record since ``since`` whose request named ``cert_arn``."""
    found = []
    for page in ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    ):
        for ev in page["Events"]:
            body = json.loads(ev["CloudTrailEvent"])
            if (body.get("requestParameters") or {}).get("certificateArn") == cert_arn:
                found.append(body)
    return found


def _await_events(ctx, ct, event_name: str, cert_arn: str, since) -> list[dict]:
    """Poll event history with backoff until a record of the call appears; raise on timeout."""
    left = ctx.time_left()
    cap = _TRAIL_BUDGET_S if left is None else max(30.0, min(_TRAIL_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        found = _events_for(ct, event_name, cert_arn, since)
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {event_name} record naming the certificate reached CloudTrail event history "
                f"within {cap:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _without_identity(body: dict) -> dict:
    """The record minus the caller's identity and address, for a failure message."""
    return {k: v for k, v in body.items() if k not in ("userIdentity", "sourceIPAddress")}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetCertificate call is recorded in CloudTrail as a read-only acm.amazonaws.com event whose
    requestParameters name exactly the certificateArn the caller asked for, in the caller's Region.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-supported-actions-in-cloudtrail.html
    """
    acm = ctx.client("acm")
    ct = ctx.client("cloudtrail")
    host = f"{ctx.unique_name('sim2real-xsvc-get-').lower()}.example.com"
    leaf, key, chain = _ca_signed_leaf(host)

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = acm.import_certificate(
        Certificate=leaf, PrivateKey=key, CertificateChain=chain,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    arn_re = rf"arn:aws[\w-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(arn_re, arn), f"ImportCertificate returned an ARN of unexpected shape {arn!r}"

    served = acm.get_certificate(CertificateArn=arn)
    assert served["Certificate"].strip() == leaf.decode().strip(), (
        "GetCertificate served a certificate body other than the imported leaf"
    )

    records = _await_events(ctx, ct, "GetCertificate", arn, since)
    assert len(records) == 1, f"expected one GetCertificate record for the ARN, found {len(records)}"
    rec = records[0]
    detail = json.dumps(_without_identity(rec), default=str)[:280]
    assert rec.get("eventSource") == "acm.amazonaws.com", f"eventSource was {rec.get('eventSource')!r}"
    assert rec.get("eventName") == "GetCertificate", f"eventName was {rec.get('eventName')!r}"
    assert rec.get("requestParameters") == {"certificateArn": arn}, (
        f"requestParameters were not exactly the requested certificateArn: {detail}"
    )
    assert rec.get("readOnly") is True, f"readOnly was {rec.get('readOnly')!r}: {detail}"
    assert "errorCode" not in rec, f"a served GetCertificate carried errorCode: {detail}"
    assert rec.get("awsRegion") == ctx.region, f"awsRegion was {rec.get('awsRegion')!r}"
    assert rec.get("recipientAccountId") == ctx.account, "recipientAccountId is not the caller's account"
    assert rec.get("eventType") == "AwsApiCall", f"eventType was {rec.get('eventType')!r}"
    assert rec.get("managementEvent") is True, f"managementEvent was {rec.get('managementEvent')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

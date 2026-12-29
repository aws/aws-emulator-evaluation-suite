"""issue-certificate-on-a-missing-ca-rejected-and-trail-records-the-error."""
from __future__ import annotations

import datetime
import json
import re
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "issue-certificate-on-a-missing-ca-rejected-and-trail-records-the-error"
GROUP = "audit-trail"
SERVICES = ["acm-pca", "cloudtrail"]

# Event history holds a management event within about 15 minutes of the call.
_TRAIL_WAIT_S = 1200.0
_OPS = ("ListCertificateAuthorities", "DescribeCertificateAuthority", "IssueCertificate")


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was meant to be refused but answered {answer!r}")


def _csr_pem(common_name: str) -> bytes:
    """A PKCS#10 request for ``common_name`` under a fresh P-256 key, PEM-encoded."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    req = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return req.public_bytes(serialization.Encoding.PEM)


def _tagged_records(trail, op: str, marker: str, since) -> list[dict]:
    """Event-history records of ``op`` since ``since`` whose user agent carries ``marker``."""
    found = []
    pages = trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": op}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("eventSource") != "acm-pca.amazonaws.com":
                continue
            if marker in (record.get("userAgent") or ""):
                found.append(record)
    return found


def _await_history(ctx, trail, marker: str, since) -> dict:
    """Records per operation in ``_OPS`` once each has one; raise when the wait runs out."""
    left = ctx.time_left()
    cap = _TRAIL_WAIT_S if left is None else max(30.0, min(_TRAIL_WAIT_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        seen = {op: _tagged_records(trail, op, marker, since) for op in _OPS}
        if all(seen.values()):
            return seen
        if time.monotonic() > deadline:
            counts = {op: len(recs) for op, recs in seen.items()}
            raise AssertionError(f"after {cap:.0f}s event history held {counts!r} records")
        # poll-interval: LookupEvents allows two requests a second per account.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """Describe and IssueCertificate naming a missing CA are refused with ResourceNotFoundException;
    event history records each with that errorCode and message, the issue with the CA as its resource
    and no requestParameters, and the served ListCertificateAuthorities with no errorCode.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/logging-using-cloudtrail-pca.html
    """
    marker = ctx.unique_name("sim2real-xsvc-trail-")
    pca = ctx.client("acm-pca", config=Config(user_agent_extra=marker))
    trail = ctx.client("cloudtrail")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert re.fullmatch(r"aws[\w-]*", partition), f"caller ARN {caller!r} names no partition"
    ca_arn = (
        f"arn:{partition}:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    )
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    listed = pca.list_certificate_authorities(MaxResults=1)
    assert isinstance(listed.get("CertificateAuthorities"), list), (
        f"ListCertificateAuthorities answered {listed!r}"
    )

    described = _refused(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn))
    issued = _refused(lambda: pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=_csr_pem(f"{marker.lower()}.example.com"),
        SigningAlgorithm="SHA256WITHECDSA",
        Validity={"Type": "DAYS", "Value": 1},
    ))
    for op, got in (("DescribeCertificateAuthority", described), ("IssueCertificate", issued)):
        assert got == ("ResourceNotFoundException", "Could not find specified CA"), (
            f"{op} on a CA that does not exist answered {got!r}"
        )

    seen = _await_history(ctx, trail, marker, since)
    for op, records in seen.items():
        for rec in records:
            assert rec.get("awsRegion") == ctx.region, f"{op} record awsRegion {rec.get('awsRegion')!r}"
            assert rec.get("recipientAccountId") == ctx.account, (
                f"{op} record names recipient account of shape {len(str(rec.get('recipientAccountId')))}"
            )
            assert rec.get("eventType") == "AwsApiCall", f"{op} record eventType {rec.get('eventType')!r}"
            assert rec.get("responseElements") is None, (
                f"{op} record holds responseElements {repr(rec.get('responseElements'))[:200]}"
            )
    for rec in seen["ListCertificateAuthorities"]:
        assert "errorCode" not in rec, f"the served list was recorded as {rec.get('errorCode')!r}"
        assert rec.get("readOnly") is True, f"the list record's readOnly is {rec.get('readOnly')!r}"
    for op, read_only in (("DescribeCertificateAuthority", True), ("IssueCertificate", False)):
        for rec in seen[op]:
            got = (rec.get("errorCode"), rec.get("errorMessage"))
            assert got == ("ResourceNotFoundException", "Could not find specified CA"), (
                f"the {op} record carries error {got!r}"
            )
            assert rec.get("readOnly") is read_only, (
                f"the {op} record's readOnly is {rec.get('readOnly')!r}, expected {read_only!r}"
            )
    for rec in seen["DescribeCertificateAuthority"]:
        params = rec.get("requestParameters") or {}
        assert params.get("certificateAuthorityArn") == ca_arn, (
            f"the Describe record's requestParameters hold keys {sorted(params)!r}"
            " and no certificateAuthorityArn equal to the one sent"
        )
    for rec in seen["IssueCertificate"]:
        # The refused issue keeps the request, CSR included, out of the record.
        assert rec.get("requestParameters") is None, (
            f"the IssueCertificate record holds requestParameters keys "
            f"{sorted(rec.get('requestParameters') or {})!r}"
        )
        want = [{"accountId": ctx.account, "type": "AWS::ACMPCA::CertificateAuthority", "ARN": ca_arn}]
        assert rec.get("resources") == want, (
            f"the IssueCertificate record names {len(rec.get('resources') or [])} resource(s) "
            "other than the requested CA"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

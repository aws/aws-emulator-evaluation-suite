"""aws-acm-key-encrypting-every-imported-private-key-refuses-direct-use-rejected."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-acm-key-encrypting-every-imported-private-key-refuses-direct-use-rejected"
GROUP = "overly-permissive"
SERVICES = ["acm", "cloudtrail", "kms"]

_ALIAS = "alias/aws/acm"
_CONTEXT_KEY = "aws:acm:arn"
# CloudTrail delivers management events within about 15 minutes.
_TRAIL_WAIT_S = 1200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _self_signed(common_name):
    """(certificate PEM, private key PEM) of a fresh P-256 self-signed certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _import(ctx, acm, label):
    cert_pem, key_pem = _self_signed(f"{ctx.unique_name(label)}.example.com")
    arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_certificate(CertificateArn=arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}",
                        arn), (
        f"ImportCertificate must return a certificate ARN of this account and Region; got {arn!r}"
    )
    return arn


def _kms_events(trail, since):
    """Every KMS management event CloudTrail holds since ``since``, parsed."""
    events = []
    pages = trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": "kms.amazonaws.com"}],
        StartTime=since,
    )
    for page in pages:
        events += [json.loads(e["CloudTrailEvent"]) for e in page["Events"]]
    return events


def _acm_context(event):
    params = event.get("requestParameters") or {}
    return (params.get("encryptionContext") or {}).get(_CONTEXT_KEY)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACM encrypts the private key of every certificate imported in a Region under the one
    AWS managed aws/acm key, as KMS's own trail records per certificate ARN, and that key refuses
    a direct Encrypt from the account's caller, who may use it only through ACM.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/data-protection.html
    """
    acm = ctx.client("acm")
    kms = ctx.client("kms")
    trail = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    first = _import(ctx, acm, "sim2real-xsvc-kmsa-")
    second = _import(ctx, acm, "sim2real-xsvc-kmsb-")

    key = kms.describe_key(KeyId=_ALIAS)["KeyMetadata"]
    assert (key["KeyManager"], key["KeyState"]) == ("AWS", "Enabled"), (
        f"{_ALIAS} must be an enabled AWS managed key; got {key['KeyManager']!r} {key['KeyState']!r}"
    )
    key_arn = key["Arn"]
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{_ALIAS}"

    # Break one thing: the caller uses the key directly instead of through ACM.
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    try:
        out = kms.encrypt(KeyId=_ALIAS, Plaintext=b"direct use")
    except ClientError as exc:
        refused = exc
    else:
        raise AssertionError(f"a direct Encrypt under {_ALIAS} must be refused; it returned {sorted(out)!r}")
    expected = (
        f"User: {caller} is not authorized to perform: kms:Encrypt on resource: {key_arn} "
        "because no resource-based policy allows the kms:Encrypt action"
    )
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message", ""))
    assert got == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}; got {got!r}"
    )
    refused_request = refused.response["ResponseMetadata"]["RequestId"]

    budget = min(_TRAIL_WAIT_S, max(60.0, (ctx.time_left() or _TRAIL_WAIT_S) - 90))
    end = time.monotonic() + budget
    reads = 0
    while True:
        events = _kms_events(trail, since)
        mine = {a: [e for e in events if _acm_context(e) == a] for a in (first, second)}
        denied = [e for e in events if e.get("requestID") == refused_request]
        if (all(mine.values()) and denied) or time.monotonic() > end:
            break
        # Backs off from 2 s: LookupEvents allows two requests per second per account.
        time.sleep(min(2 * 1.5 ** reads, 15))
        reads += 1
    assert all(mine.values()) and denied, (
        f"within {budget:.0f}s CloudTrail must record ACM's Encrypt for both certificates and the "
        f"refused direct Encrypt; found {[len(v) for v in mine.values()]} and {len(denied)}"
    )

    # Positive control: ACM's own use of the same key succeeds, once per certificate.
    used_keys = set()
    for cert_arn, records in mine.items():
        for event in records:
            assert event["eventName"] == "Encrypt" and "errorCode" not in event, (
                f"ACM's KMS call for a certificate must be a successful Encrypt; got "
                f"{event['eventName']!r} error {event.get('errorCode')!r}"
            )
            assert event["userIdentity"] == {"type": "AWSService", "invokedBy": "acm.amazonaws.com"}, (
                f"the private key must be encrypted by ACM itself; identity {event['userIdentity']!r}"
            )
            assert event["requestParameters"]["keyId"] == alias_arn, (
                f"ACM must name {alias_arn!r}; it named {event['requestParameters']['keyId']!r}"
            )
            used_keys |= {r["ARN"] for r in event.get("resources", [])}
    assert used_keys == {key_arn}, (
        f"both certificates' private keys must be encrypted under the one key {_ALIAS} targets; "
        f"the trail names {sorted(used_keys)!r}"
    )

    # The refusal, read back at KMS's trail: the caller's Encrypt failed and produced nothing.
    record = denied[0]
    assert (record["eventName"], record.get("errorCode"), record["userIdentity"].get("arn")) == (
        "Encrypt", "AccessDenied", caller), (
        f"the trail must hold the caller's refused Encrypt; got {record['eventName']!r} "
        f"{record.get('errorCode')!r} by an identity of type {record['userIdentity'].get('type')!r}"
    )
    assert record.get("responseElements") is None, "a refused Encrypt must return no ciphertext"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""get-certificate-of-a-deleted-certificate-rejected-and-trail-records-no-body."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-certificate-of-a-deleted-certificate-rejected-and-trail-records-no-body"
GROUP = "audit-trail"
SERVICES = ["acm", "cloudtrail"]

# Management events reach CloudTrail event history within about 15 minutes of the call.
_HISTORY_WAIT_S = 1200.0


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _chained_pair(name: str) -> tuple[bytes, bytes, bytes]:
    """Leaf certificate, its PKCS#8 key and the issuing root, all PEM, for ``name``."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Test Issuer")])
    root = (
        x509.CertificateBuilder()
        .subject_name(root_subject)
        .issuer_name(root_subject)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=60))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(root_subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=45))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    enc = serialization.Encoding.PEM
    key_pem = key.private_bytes(enc, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return leaf.public_bytes(enc), key_pem, root.public_bytes(enc)


def _records(ct, cert_arn: str, since) -> list[dict]:
    """GetCertificate records since ``since`` whose request named ``cert_arn``."""
    out = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "GetCertificate"}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            rec = json.loads(ev["CloudTrailEvent"])
            if (rec.get("requestParameters") or {}).get("certificateArn") == cert_arn:
                out.append(rec)
    return out


def _until_both(ctx, ct, cert_arn: str, since) -> tuple[dict, dict]:
    """(served record, refused record) once event history holds both; raise when the wait ends."""
    left = ctx.time_left()
    cap = _HISTORY_WAIT_S if left is None else max(30.0, min(_HISTORY_WAIT_S, left - 60.0))
    end = time.monotonic() + cap
    gap = 2.0
    while True:
        recs = _records(ct, cert_arn, since)
        served = [r for r in recs if "errorCode" not in r]
        refused = [r for r in recs if "errorCode" in r]
        if served and refused:
            assert len(served) == 1 and len(refused) == 1, (
                f"expected one served and one refused record, saw {len(served)} and {len(refused)}"
            )
            return served[0], refused[0]
        if time.monotonic() > end:
            raise AssertionError(
                f"after {cap:.0f}s event history held {len(served)} served and {len(refused)} "
                "refused GetCertificate record(s) for the certificate, expected one of each"
            )
        time.sleep(gap)
        gap = min(gap * 2, 30.0)


def _pem_blocks(text: str) -> list[str]:
    """The PEM certificate blocks in ``text``, whitespace-normalised."""
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)
    return ["".join(b.split()) for b in blocks]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetCertificate returns the certificate and chain, and after DeleteCertificate is refused with
    ResourceNotFoundException; CloudTrail records both calls, only the refused one with errorCode, and
    neither record holds a certificate body in responseElements.
    """
    acm = ctx.client("acm")
    ct = ctx.client("cloudtrail")
    name = f"{ctx.unique_name('sim2real-xsvc-gone-').lower()}.example.org"
    leaf, key, root = _chained_pair(name)

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    arn = acm.import_certificate(
        Certificate=leaf, PrivateKey=key, CertificateChain=root,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    shape = rf"arn:aws[\w-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"ImportCertificate returned an ARN of unexpected shape {arn!r}"

    got = acm.get_certificate(CertificateArn=arn)
    assert _pem_blocks(got["Certificate"]) == _pem_blocks(leaf.decode()), (
        "the served certificate is not the imported leaf"
    )
    assert _pem_blocks(got["CertificateChain"]) == _pem_blocks(root.decode()), (
        "the served chain is not the imported root"
    )

    acm.delete_certificate(CertificateArn=arn)
    code, message = _refusal(lambda: acm.describe_certificate(CertificateArn=arn))
    assert (code, message) == ("ResourceNotFoundException", f"Could not find certificate {arn}."), (
        f"DescribeCertificate of the deleted certificate answered {(code, message)!r}"
    )
    code, message = _refusal(lambda: acm.get_certificate(CertificateArn=arn))
    assert (code, message) == ("ResourceNotFoundException", f"Could not find certificate {arn}."), (
        f"GetCertificate of the deleted certificate answered {(code, message)!r}"
    )

    served, refused = _until_both(ctx, ct, arn, since)
    assert served.get("responseElements") is None, (
        f"the served record holds responseElements {repr(served.get('responseElements'))[:200]}"
    )
    assert refused.get("errorCode") == "ResourceNotFoundException", (
        f"the refused record's errorCode was {refused.get('errorCode')!r}"
    )
    assert refused.get("errorMessage") == f"Could not find certificate {arn}.", (
        f"the refused record's errorMessage was {refused.get('errorMessage')!r}"
    )
    assert refused.get("responseElements") is None, (
        f"the refused record holds responseElements {repr(refused.get('responseElements'))[:200]}"
    )
    for label, rec in (("served", served), ("refused", refused)):
        assert rec.get("readOnly") is True, f"the {label} record's readOnly was {rec.get('readOnly')!r}"
        assert rec.get("eventSource") == "acm.amazonaws.com", (
            f"the {label} record's eventSource was {rec.get('eventSource')!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

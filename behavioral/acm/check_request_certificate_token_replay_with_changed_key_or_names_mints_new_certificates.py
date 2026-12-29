"""request-certificate-token-replay-with-changed-key-or-names-mints-new-certificates."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-token-replay-with-changed-key-or-names-mints-new-certificates"
GROUP = "idempotency"
SERVICES = ["acm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _request(acm, **params) -> str:
    """RequestCertificate with DNS validation, waiting out a throttle a bounded number of times."""
    for attempt in range(6):
        try:
            return acm.request_certificate(ValidationMethod="DNS", **params)["CertificateArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _shaped(ctx, arn: str) -> None:
    """Assert ``arn`` is an ACM certificate ARN of the run's own Region and account."""
    form = (rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:certificate/"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(form, arn), f"RequestCertificate returned {arn!r}, not a certificate ARN"


def _describe(acm, arn: str, *fields: str) -> dict:
    """DescribeCertificate, polling until a just-requested certificate reads with ``fields`` set."""
    cert: dict = {}
    for attempt in range(10):
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if all(f in cert for f in fields):
                return cert
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"the certificate never read with {fields!r}; last keys {sorted(cert)!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Reusing an idempotency token for the same domain with another key algorithm or another name
    list requests a separate certificate carrying those settings; only the identical replay collapses.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-tokkey-").rstrip("-").lower()
    apex = f"{stem}.example.com"
    extra = f"www.{stem}.example.com"
    token = uuid.uuid4().hex[:30]
    labels = [{"Key": "sim2real", "Value": CHECK}]

    base = _request(acm, DomainName=apex, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=base: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, base)

    ec = _request(acm, DomainName=apex, IdempotencyToken=token, KeyAlgorithm="EC_prime256v1",
                  Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=ec: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, ec)

    wide = _request(acm, DomainName=apex, IdempotencyToken=token,
                    SubjectAlternativeNames=[apex, extra], Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=wide: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, wide)

    same = _request(acm, DomainName=apex, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=same: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, same)

    distinct = len({base, ec, wide})
    assert distinct == 3, (
        f"the base, key-algorithm and name-list requests under one token gave {distinct} "
        "distinct certificates, expected 3"
    )
    assert same == base, (
        "the identical replay did not return the base certificate "
        f"(equal to the EC one: {same == ec!r}, to the two-name one: {same == wide!r})"
    )

    got = {}
    for label, arn in (("base", base), ("ec", ec), ("wide", wide)):
        cert = _describe(acm, arn, "DomainName", "KeyAlgorithm", "SubjectAlternativeNames")
        got[label] = (cert["DomainName"], cert["KeyAlgorithm"],
                      sorted(cert.get("SubjectAlternativeNames", [])))
    want = {
        "base": (apex, "RSA-2048", [apex]),
        "ec": (apex, "EC-prime256v1", [apex]),
        "wide": (apex, "RSA-2048", sorted([apex, extra])),
    }
    assert got == want, f"the certificates read back as {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

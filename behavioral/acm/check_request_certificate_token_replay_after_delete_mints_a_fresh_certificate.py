"""request-certificate-token-replay-after-delete-mints-a-fresh-certificate."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-token-replay-after-delete-mints-a-fresh-certificate"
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


def _gone(acm, arn: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeCertificate until the deleted certificate is refused; the (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            acm.describe_certificate(CertificateArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted certificate was still readable after {budget_s}s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once the certificate a token produced is deleted, replaying the identical request with that
    token requests a fresh certificate rather than answering with the deleted one's ARN.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-tokdel-").rstrip("-").lower()
    name = f"{stem}.example.com"
    token = uuid.uuid4().hex[:26]
    labels = [{"Key": "sim2real", "Value": CHECK}]
    left = ctx.time_left()
    left = 300.0 if left is None else left

    old = _request(acm, DomainName=name, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=old: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, old)
    again = _request(acm, DomainName=name, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=again: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, again)
    assert again == old, "the identical replay before any delete returned another certificate"

    acm.delete_certificate(CertificateArn=old)
    got = _gone(acm, old, max(10.0, min(60.0, left - 120.0)))
    assert got == ("ResourceNotFoundException", f"Could not find certificate {old}."), (
        f"reading the deleted certificate gave {got!r}"
    )

    fresh = _request(acm, DomainName=name, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=fresh: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, fresh)
    assert fresh != old, "the replay after the delete answered with the deleted certificate's ARN"

    cert = _describe(acm, fresh, "CertificateArn", "DomainName", "Status")
    seen = (cert["CertificateArn"] == fresh, cert["DomainName"], cert["Status"])
    assert seen == (True, name, "PENDING_VALIDATION"), (
        f"the fresh certificate read back as (own ARN, domain, status) {seen!r}"
    )

    repeat = _request(acm, DomainName=name, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=repeat: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, repeat)
    assert repeat == fresh, (
        "a further identical replay did not return the fresh certificate "
        f"(equal to the deleted one: {repeat == old!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""request-certificate-token-replay-with-another-domain-mints-a-second-certificate."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-token-replay-with-another-domain-mints-a-second-certificate"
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
    """An idempotency token binds to the request it came with: reusing it for another domain name
    requests a second certificate, while the identical replay still returns the first.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-tokdom-").rstrip("-").lower()
    domain_a = f"{stem}-first.example.com"
    domain_b = f"{stem}-second.example.com"
    token = uuid.uuid4().hex[:28]
    labels = [{"Key": "sim2real", "Value": CHECK}]

    first = _request(acm, DomainName=domain_a, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=first: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, first)

    second = _request(acm, DomainName=domain_b, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=second: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, second)
    assert second != first, (
        "the token reused with another domain name returned the first request's certificate"
    )

    replay = _request(acm, DomainName=domain_a, IdempotencyToken=token, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=replay: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, replay)
    assert replay == first, (
        "the identical replay of the first request did not return its certificate "
        f"(same ARN: {replay == first!r}, equal to the second: {replay == second!r})"
    )

    one = _describe(acm, first, "DomainName", "Status", "Type")
    two = _describe(acm, second, "DomainName", "Status", "Type")
    got = {
        "first": (one["DomainName"], one["Status"], one["Type"]),
        "second": (two["DomainName"], two["Status"], two["Type"]),
    }
    want = {
        "first": (domain_a, "PENDING_VALIDATION", "AMAZON_ISSUED"),
        "second": (domain_b, "PENDING_VALIDATION", "AMAZON_ISSUED"),
    }
    assert got == want, f"the two certificates read back as {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

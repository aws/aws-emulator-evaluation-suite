"""idempotency-token-reused-with-n2-root-hierarchy-issues-a-separate-certificate."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "idempotency-token-reused-with-n2-root-hierarchy-issues-a-separate-certificate"
GROUP = "amazon-n2"
SERVICES = ["acm"]


def _discard(acm, arn: str):
    """Delete one certificate on cleanup; a ResourceNotFoundException means it is already gone."""

    def run_delete() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_delete


def _cert(acm, arn: str) -> dict:
    """DescribeCertificate of a fresh request, retried on ResourceNotFoundException for 60 s."""
    limit = time.monotonic() + 60.0
    while True:
        try:
            return acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > limit:
            raise AssertionError("a requested certificate stayed unreadable for 60 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A repeated request with one IdempotencyToken returns its first certificate, but the same
    token and name with an N2 RootHierarchyType issue a second, N2 certificate that repeats too.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    host = f"tok.{ctx.unique_name('sim2real-n2idem').lower()}.example.com"
    token = uuid.uuid4().hex[:24]
    marks = [{"Key": "sim2real", "Value": CHECK}]
    form = rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"

    def public_request() -> str:
        return acm.request_certificate(
            DomainName=host, ValidationMethod="DNS", IdempotencyToken=token, Tags=marks,
        )["CertificateArn"]

    def n2_request() -> str:
        return acm.request_certificate(
            DomainName=host, ValidationMethod="DNS", IdempotencyToken=token, Tags=marks,
            RootHierarchyType="N2_AMAZON_MANAGED",
        )["CertificateArn"]

    first = public_request()
    ctx.on_cleanup(_discard(acm, first))
    assert re.fullmatch(form, first), f"the public request returned {first!r}"
    again = public_request()
    ctx.on_cleanup(_discard(acm, again))
    assert again == first, "repeating the identical request with its token minted a second certificate"

    n2 = n2_request()
    ctx.on_cleanup(_discard(acm, n2))
    assert re.fullmatch(form, n2), f"the N2 request returned {n2!r}"
    assert n2 != first, "the N2 request with the public request's token returned the public certificate"
    n2_again = n2_request()
    ctx.on_cleanup(_discard(acm, n2_again))
    assert n2_again == n2, "repeating the N2 request with its token minted a third certificate"

    public_cert = _cert(acm, first)
    n2_cert = _cert(acm, n2)
    public_view = (public_cert["DomainName"], public_cert.get("RootHierarchyType"))
    n2_view = (n2_cert["DomainName"], n2_cert.get("RootHierarchyType"))
    assert public_view == (host, None), f"the public certificate described {public_view!r}"
    assert n2_view == (host, "N2_AMAZON_MANAGED"), f"the N2 certificate described {n2_view!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

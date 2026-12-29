"""request-certificate-san-validation-domain-below-the-san-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-san-validation-domain-below-the-san-rejected"
GROUP = "domain-validation-options"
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


def _request(ctx, acm, primary: str, san: str, validation_domain: str):
    """Request ``primary`` plus ``san`` with a validation option on the SAN; ARN or (code, message)."""
    try:
        arn = acm.request_certificate(
            DomainName=primary,
            SubjectAlternativeNames=[san],
            ValidationMethod="DNS",
            DomainValidationOptions=[{"DomainName": san, "ValidationDomain": validation_domain}],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["CertificateArn"]
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException"))
    return arn, None


def _described(ctx, acm, arn: str, *fields: str) -> dict:
    """DescribeCertificate, retried while a fresh request is unreadable or its record lacks ``fields``."""
    deadline = time.monotonic() + 60
    attempt = 0
    while True:
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if all(f in cert for f in fields):
                return cert
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline or (ctx.time_left() or 900.0) < 45:
            raise AssertionError(f"the accepted certificate never described with {fields!r}")
        time.sleep(min(0.5 * 2 ** attempt, 2.0))
        attempt += 1


def _listing_with(ctx, acm, arn: str) -> dict[str, str | None]:
    """ARN to DomainName across all statuses and pages, polled until a fresh ``arn`` is listed."""
    statuses = ["PENDING_VALIDATION", "ISSUED", "INACTIVE", "EXPIRED", "VALIDATION_TIMED_OUT", "REVOKED", "FAILED"]
    deadline = time.monotonic() + 120
    while True:
        listed = {}
        for page in acm.get_paginator("list_certificates").paginate(CertificateStatuses=statuses):
            listed.update({c["CertificateArn"]: c.get("DomainName") for c in page["CertificateSummaryList"]})
            if (ctx.time_left() or 900.0) < 30:
                raise AssertionError("ran out of time paging ListCertificates")
        if arn in listed:
            return listed
        if time.monotonic() > deadline or (ctx.time_left() or 900.0) < 45:
            raise AssertionError("the accepted certificate never appeared in ListCertificates")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A validation option for a subject alternative name is held to the same superdomain rule: a
    domain below the SAN is refused naming the SAN, and the SAN's parent is accepted and kept for it.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_DomainValidationOption.html
    """
    acm = ctx.client("acm")
    zone = f"{ctx.unique_name('sim2real-sanvd').lower()}.example.com"
    primary = f"app.{zone}"
    san = f"img.cdn.{zone}"
    parent = f"cdn.{zone}"
    below = f"x.{san}"

    arn, got = _request(ctx, acm, primary, san, below)
    assert arn is None, "a validation domain below the SAN was accepted"
    want = (
        "InvalidDomainValidationOptionsException",
        f"The validation domain, {below}, must be a superdomain of the requested domain, {san}.",
    )
    assert got == want, f"the SAN option below its name answered {got!r}, expected {want!r}"

    arn, got = _request(ctx, acm, primary, san, parent)
    assert got is None, f"the SAN option naming its parent zone was refused: {got!r}"
    assert re.fullmatch(rf"arn:[\w-]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", arn), (
        f"the accepted request returned an ARN of an unexpected form: {arn!r}"
    )
    cert = _described(ctx, acm, arn, "DomainValidationOptions")
    kept = {o["DomainName"]: o.get("ValidationDomain") for o in cert["DomainValidationOptions"]}
    assert kept == {primary: primary, san: parent}, (
        f"expected {primary!r} to validate itself and {san!r} through {parent!r}, got {kept!r}"
    )
    listed = _listing_with(ctx, acm, arn)
    under = [a for a, name in listed.items() if name == primary]
    assert under == [arn], f"expected only the accepted certificate under {primary!r}, got {len(under)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

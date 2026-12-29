"""request-certificate-long-first-name-outranks-a-validation-domain-below-it."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-long-first-name-outranks-a-validation-domain-below-it"
GROUP = "domain-validation-options"
SERVICES = ["acm"]

_CAP = 64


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


def _sized(zone: str, length: int) -> str:
    """A name under ``zone`` exactly ``length`` characters long."""
    pad = length - len(zone) - 1
    assert 1 <= pad <= 63, f"cannot reach {length} characters under {zone!r} with one label"
    return "p" * pad + "." + zone


def _outcome(ctx, acm, **request) -> tuple[str, str] | str:
    """The (code, message) RequestCertificate is refused with, or the ARN it accepted (deleted later)."""
    try:
        arn = acm.request_certificate(
            ValidationMethod="DNS", Tags=[{"Key": "sim2real", "Value": CHECK}], **request
        )["CertificateArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException"))
    return arn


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


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With a 65-character first name and a ValidationDomain below it, the length refusal wins over
    the not-a-superdomain one; the 64-character name with its zone as ValidationDomain is accepted.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    zone = f"{ctx.unique_name('sim2real-prec').lower()}.example.com"
    too_long = _sized(zone, _CAP + 1)
    fits = _sized(zone, _CAP)

    got = _outcome(ctx, acm, DomainName=too_long,
                   DomainValidationOptions=[{"DomainName": too_long, "ValidationDomain": f"x.{too_long}"}])
    want = ("InvalidDomainValidationOptionsException", f"The first domain name can be no longer than {_CAP} characters.")
    assert got == want, f"both breaks together answered {got!r}, expected the length refusal {want!r}"

    arn = _outcome(ctx, acm, DomainName=fits, DomainValidationOptions=[{"DomainName": fits, "ValidationDomain": zone}])
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:[\w-]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", arn
    ), f"the request with both inputs repaired answered {arn!r}, expected a certificate ARN"
    listed = _listing_with(ctx, acm, arn)
    assert listed[arn] == fits, f"the accepted certificate lists under {listed[arn]!r}"
    left = [a for a, name in listed.items() if name == too_long]
    assert left == [], f"the refused request left {len(left)} certificate(s) under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

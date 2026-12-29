"""request-certificate-first-domain-name-over-64-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-first-domain-name-over-64-characters-rejected"
GROUP = "domain-name-limits"
SERVICES = ["acm"]

_FIRST_NAME_MAX = 64
_STATUSES = ["PENDING_VALIDATION", "ISSUED", "INACTIVE", "EXPIRED", "VALIDATION_TIMED_OUT", "REVOKED", "FAILED"]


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


def _name_of_length(prefix: str, length: int) -> str:
    """A name under example.com exactly ``length`` characters long, padded in its first label."""
    tail = f".{prefix}.example.com"
    pad = length - len(tail)
    assert 1 <= pad <= 63, f"cannot pad {tail!r} to {length} characters with one label"
    return "n" * pad + tail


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The first domain name is capped at 64 characters: 65 is refused and creates nothing, 64 is
    accepted, and the same 65-character name is accepted as a subject alternative name.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    prefix = ctx.unique_name("sim2real-cn").lower()
    at_limit = _name_of_length(prefix, _FIRST_NAME_MAX)
    past_limit = _name_of_length(prefix, _FIRST_NAME_MAX + 1)
    labels = [{"Key": "sim2real", "Value": CHECK}]

    try:
        result = acm.request_certificate(DomainName=past_limit, ValidationMethod="DNS", Tags=labels)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda a=result["CertificateArn"]: acm.delete_certificate(CertificateArn=a),
                                 "ResourceNotFoundException"))
        raise AssertionError(f"a {len(past_limit)}-character first domain name was accepted: {result!r}")
    want = (
        "InvalidDomainValidationOptionsException",
        f"The first domain name can be no longer than {_FIRST_NAME_MAX} characters.",
    )
    assert got == want, f"a {len(past_limit)}-character first name answered {got!r}, expected {want!r}"

    arn = acm.request_certificate(
        DomainName=at_limit, SubjectAlternativeNames=[past_limit], ValidationMethod="DNS", Tags=labels,
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[\w-]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", arn), (
        f"the accepted request returned an ARN of an unexpected form: {arn!r}"
    )

    cert = _described(ctx, acm, arn, "DomainName", "SubjectAlternativeNames", "DomainValidationOptions")
    assert cert["DomainName"] == at_limit, f"DomainName read back as {cert['DomainName']!r}"
    assert set(cert["SubjectAlternativeNames"]) == {at_limit, past_limit}, (
        f"SubjectAlternativeNames read back as {cert['SubjectAlternativeNames']!r}"
    )
    validated = {o["DomainName"] for o in cert["DomainValidationOptions"]}
    assert validated == {at_limit, past_limit}, f"validation options cover {sorted(validated)!r}"

    deadline = time.monotonic() + 120
    while True:
        listed = {}
        for page in acm.get_paginator("list_certificates").paginate(CertificateStatuses=_STATUSES):
            listed.update({c["CertificateArn"]: c.get("DomainName") for c in page["CertificateSummaryList"]})
            if (ctx.time_left() or 900.0) < 30:
                raise AssertionError("ran out of time paging ListCertificates")
        if arn in listed:
            break
        if time.monotonic() > deadline or (ctx.time_left() or 900.0) < 45:
            raise AssertionError("the accepted certificate never appeared in ListCertificates")
        time.sleep(2)
    assert listed[arn] == at_limit, f"the accepted certificate lists under {listed[arn]!r}"
    stray = [a for a, name in listed.items() if name == past_limit]
    assert stray == [], f"the refused first name has {len(stray)} certificate(s) under it"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

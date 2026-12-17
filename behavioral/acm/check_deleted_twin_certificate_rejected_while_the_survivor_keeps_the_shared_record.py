"""deleted-twin-certificate-rejected-while-the-survivor-keeps-the-shared-record."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-twin-certificate-rejected-while-the-survivor-keeps-the-shared-record"
GROUP = "dns-validation"
SERVICES = ["acm"]

_ARN_RE = re.compile(r"^arn:aws[a-z-]*:acm:([a-z0-9-]+):(\d{12}):certificate/[0-9a-f-]{36}$")
# The not-found message template, its run-specific certificate ARN matched by shape.
_GONE_RE = re.compile(
    r"^Could not find certificate (arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:certificate/[0-9a-f-]{36})\.$"
)
_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _deadline(ctx, cap_s: float) -> float:
    return time.monotonic() + max(30.0, min(cap_s, (ctx.time_left() or 900.0) - 60.0))


def _certificate(ctx, acm, domain: str) -> str:
    """One DNS-validated certificate for ``domain``, its delete registered as it returns."""
    arn = acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[_TAG],
    )["CertificateArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException")
    )
    shape = _ARN_RE.match(arn)
    assert shape, f"RequestCertificate returned an ARN of unexpected shape: {arn!r}"
    assert shape.group(1) == ctx.region and shape.group(2) == ctx.account, (
        f"certificate ARN names region {shape.group(1)!r} (expected {ctx.region!r}) "
        "or an account other than the caller's"
    )
    return arn


def _record(ctx, acm, arn: str) -> dict:
    """The validation CNAME of a one-name certificate, polled until ACM has minted it."""
    deadline = _deadline(ctx, 240.0)
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        options = cert.get("DomainValidationOptions") or []
        if options and "ResourceRecord" in options[0]:
            return options[0]["ResourceRecord"]
        if cert.get("Status") == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(
                f"no validation record; status {cert.get('Status')!r}, options {options!r}"
            )
        time.sleep(2)


def _listed(acm) -> set[str]:
    """Every certificate ARN ListCertificates reports, all pages."""
    pages = acm.get_paginator("list_certificates").paginate()
    return {c["CertificateArn"] for page in pages for c in page["CertificateSummaryList"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After one of two same-name certificates is deleted, reads and tag writes on its ARN are
    refused as not found, while its twin still serves the same validation record and takes tags.
    """
    acm = ctx.client("acm")
    # A parent no one has registered: ACM fails a reserved name such as example.com before it
    # mints a validation record, and DNS validation contacts no one.
    domain = f"www.dv{uuid.uuid4().hex[:16]}.com"

    kept = _certificate(ctx, acm, domain)
    dropped = _certificate(ctx, acm, domain)
    assert kept != dropped, "two requests with distinct idempotency tokens returned one certificate"
    before = _record(ctx, acm, kept)
    assert _record(ctx, acm, dropped) == before, "same-name certificates got different records"

    acm.delete_certificate(CertificateArn=dropped)

    deadline = _deadline(ctx, 120.0)
    while True:
        try:
            acm.describe_certificate(CertificateArn=dropped)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted certificate still describes after its delete")
        time.sleep(2)

    cert_id = dropped.rsplit("/", 1)[1]
    code, message = _refusal(lambda: acm.describe_certificate(CertificateArn=dropped))
    named = _GONE_RE.match(message)
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("Could not find certificate arn:")
        and message.endswith(f":certificate/{cert_id}.")
        and named
        and named.group(1) == dropped
    ), f"describing the deleted ARN gave {(code, message)!r}"
    extra = {"Key": "stage", "Value": "after-delete"}
    code, message = _refusal(
        lambda: acm.add_tags_to_certificate(CertificateArn=dropped, Tags=[extra])
    )
    named = _GONE_RE.match(message)
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("Could not find certificate arn:")
        and message.endswith(f":certificate/{cert_id}.")
        and named
        and named.group(1) == dropped
    ), f"tagging the deleted ARN gave {(code, message)!r}"

    deadline = _deadline(ctx, 120.0)
    while True:
        listed = _listed(acm)
        if kept in listed and dropped not in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListCertificates: survivor listed {kept in listed}, deleted listed "
                f"{dropped in listed}; expected True and False"
            )
        time.sleep(2)

    after = _record(ctx, acm, kept)
    assert after == before, f"the survivor's record changed from {before!r} to {after!r}"
    acm.add_tags_to_certificate(CertificateArn=kept, Tags=[extra])
    tags_now = acm.list_tags_for_certificate(CertificateArn=kept)["Tags"]
    assert sorted(tags_now, key=lambda t: t["Key"]) == [_TAG, extra], (
        f"the survivor's tags are {tags_now!r}, expected the request tag and {extra!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

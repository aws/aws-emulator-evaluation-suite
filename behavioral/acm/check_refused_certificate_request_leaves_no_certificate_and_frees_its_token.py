"""refused-certificate-request-leaves-no-certificate-and-frees-its-token."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'refused-certificate-request-leaves-no-certificate-and-frees-its-token'
GROUP = 'request-validation'
SERVICES = ['acm']

_ENUM_REFUSAL = (
    "1 validation error detected: Value of the input at 'options.validationMethod' failed to "
    "satisfy constraint: Member must satisfy enum value set: [HTTP, DNS, EMAIL]"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_cert(acm, arn: str):
    return _teardown(lambda: acm.delete_certificate(CertificateArn=arn), "ResourceNotFoundException")


def _listed_for(acm, domain: str) -> list[str]:
    """ARNs of every pending certificate whose primary name is ``domain``, over all pages."""
    found = []
    pages = acm.get_paginator("list_certificates").paginate(
        CertificateStatuses=["PENDING_VALIDATION"]
    )
    for page in pages:
        for summary in page["CertificateSummaryList"]:
            if summary.get("DomainName") == domain:
                found.append(summary["CertificateArn"])
    return found


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 2.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control certificate never listed within {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 2.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _assert_cert_arn(ctx, arn) -> None:
    """A certificate ARN is arn:<partition>:acm:<region>:<account>:certificate/<uuid>."""
    form = (rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/"
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert isinstance(arn, str) and re.fullmatch(form, arn), (
        f"CertificateArn {arn!r} is not arn:<partition>:acm:<region>:<account>:certificate/<uuid>"
    )


def _domain(ctx, prefix: str) -> str:
    return f"{ctx.unique_name(prefix).lower().replace('_', '-')}.example.com"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A RequestCertificate refused for its Options.ValidationMethod creates no certificate, and its
    IdempotencyToken then serves the corrected request, which a repeat answers with the same ARN.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    control_domain = _domain(ctx, "sim2real-behav-acm-ctl-")
    control_arn = acm.request_certificate(
        DomainName=control_domain, ValidationMethod="DNS",
        IdempotencyToken=uuid.uuid4().hex, Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_delete_cert(acm, control_arn))
    _assert_cert_arn(ctx, control_arn)
    latency, control_listed = _latency(lambda: _listed_for(acm, control_domain))
    assert control_listed == [control_arn], f"control listing was {control_listed!r}"

    domain = _domain(ctx, "sim2real-behav-acm-ref-")
    token = uuid.uuid4().hex
    try:
        unexpected = acm.request_certificate(
            DomainName=domain, ValidationMethod="DNS", IdempotencyToken=token,
            Options={"ValidationMethod": "PHONE"}, Tags=tag,
        )
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        ctx.on_cleanup(_delete_cert(acm, unexpected["CertificateArn"]))
        raise AssertionError(f"an unknown Options.ValidationMethod was accepted: {unexpected!r}")
    assert err["Code"] == "ValidationException", f"refusal code was {err['Code']!r}"
    assert err["Message"] == _ENUM_REFUSAL, f"refusal message was {err['Message']!r}"

    seen = _absent_for(lambda: _listed_for(acm, domain), latency)
    assert seen == [], f"{len(set(seen))} certificate(s) listed for the refused request's name"

    corrected = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", IdempotencyToken=token,
        Options={"ValidationMethod": "DNS"}, Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_delete_cert(acm, corrected))
    _assert_cert_arn(ctx, corrected)
    assert corrected != control_arn, "the corrected request answered the control certificate"
    repeat = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", IdempotencyToken=token,
        Options={"ValidationMethod": "DNS"}, Tags=tag,
    )["CertificateArn"]
    if repeat != corrected:
        ctx.on_cleanup(_delete_cert(acm, repeat))
    _assert_cert_arn(ctx, repeat)
    assert repeat == corrected, "a repeat of the corrected request answered a different ARN"

    _, listed = _latency(lambda: _listed_for(acm, domain))
    assert listed == [corrected], f"the name lists {len(listed)} certificate(s), not the one requested"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

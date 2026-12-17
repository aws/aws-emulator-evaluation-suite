"""dns-validation-record-is-shared-by-certificates-for-one-name."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dns-validation-record-is-shared-by-certificates-for-one-name"
GROUP = "dns-validation"
SERVICES = ["acm"]

_ARN_RE = re.compile(r"^arn:aws[a-z-]*:acm:([a-z0-9-]+):(\d{12}):certificate/[0-9a-f-]{36}$")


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


def _request(ctx, acm, domain: str) -> str:
    """A DNS-validated public certificate for ``domain`` alone; its delete is registered at once."""
    arn = acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException")
    )
    shape = _ARN_RE.match(arn)
    assert shape, f"RequestCertificate returned an ARN of unexpected shape: {arn!r}"
    assert shape.group(1) == ctx.region and shape.group(2) == ctx.account, (
        f"certificate ARN names region {shape.group(1)!r}, expected {ctx.region!r}, "
        "or an account other than the caller's"
    )
    return arn


def _validation_option(ctx, acm, arn: str) -> dict:
    """The certificate's single DomainValidationOptions entry, once it carries a ResourceRecord."""
    deadline = time.monotonic() + max(30.0, min(240.0, (ctx.time_left() or 900.0) - 60.0))
    last = None
    while True:
        last = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        options = last.get("DomainValidationOptions") or []
        if options and "ResourceRecord" in options[0]:
            assert len(options) == 1, f"one name was requested, got options {options!r}"
            return options[0]
        if last.get("Status") == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(
                f"no DNS validation ResourceRecord appeared; last status {last.get('Status')!r}, "
                f"options {options!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two certificates requested for one name get the identical DNS validation CNAME, so one
    record validates both; a certificate for another name gets a different name and value.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html
    """
    acm = ctx.client("acm")
    # A parent no one has registered: ACM fails a reserved name such as example.com before it
    # mints a validation record, and DNS validation contacts no one.
    parent = f"dv{uuid.uuid4().hex[:16]}.com"
    shared = f"app.{parent}"
    other = f"api.{parent}"

    first_arn = _request(ctx, acm, shared)
    second_arn = _request(ctx, acm, shared)
    other_arn = _request(ctx, acm, other)
    assert len({first_arn, second_arn, other_arn}) == 3, (
        f"three requests with distinct idempotency tokens returned {len({first_arn, second_arn, other_arn})} distinct certificates, expected 3"
    )

    first = _validation_option(ctx, acm, first_arn)
    second = _validation_option(ctx, acm, second_arn)
    third = _validation_option(ctx, acm, other_arn)

    for name, opt in ((shared, first), (shared, second), (other, third)):
        assert opt["DomainName"] == name, f"validation option names {opt['DomainName']!r}, not {name!r}"
        assert opt["ValidationMethod"] == "DNS", f"{name}: method {opt.get('ValidationMethod')!r}"
        record = opt["ResourceRecord"]
        assert record["Type"] == "CNAME", f"{name}: record type {record['Type']!r}"
        head, _, rest = record["Name"].partition(".")
        assert re.fullmatch(r"_[0-9a-f]{32}", head) and rest == f"{name}.", (
            f"{name}: record name {record['Name']!r} is not _<32 hex>.{name}."
        )
        assert re.fullmatch(r"_[0-9a-f]{32}\.[a-z0-9.-]+\.$", record["Value"]), (
            f"{name}: record value {record['Value']!r} is not an _<32 hex> label on a host"
        )

    one, two, three = first["ResourceRecord"], second["ResourceRecord"], third["ResourceRecord"]
    assert one["Name"] == two["Name"], (
        f"same-name certificates got different record names: {one['Name']!r} vs {two['Name']!r}"
    )
    assert one["Value"] == two["Value"], (
        f"same-name certificates got different record values: {one['Value']!r} vs {two['Value']!r}"
    )
    assert three["Name"] != one["Name"], (
        f"a different name reused the record name {three['Name']!r}"
    )
    assert three["Value"] != one["Value"], (
        f"a different name reused the record value {three['Value']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

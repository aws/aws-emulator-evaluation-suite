"""n2-certificate-is-export-enabled-by-default."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-is-export-enabled-by-default"
GROUP = "export"
SERVICES = ["acm"]


def _host(ctx, prefix: str) -> str:
    """A unique, DNS-safe host under example.com."""
    label = re.sub(r"[^a-z0-9-]", "-", ctx.unique_name(prefix).lower())[:60].strip("-")
    return f"{label}.example.com"


def _request(ctx, acm, **kwargs) -> str:
    arn = acm.request_certificate(
        ValidationMethod="DNS", Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException"))
    pattern = rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, arn), f"RequestCertificate returned an ARN of unexpected shape: {arn!r}"
    return arn


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, timeout_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {timeout_s}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Amazon N2 certificate requested without Options is export-enabled, unlike a standard public
    certificate: its record says so, and ExportCertificate refuses it only as not yet issued.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-request.html"""
    acm = ctx.client("acm")
    n2_arn = _request(ctx, acm, DomainName=_host(ctx, "sim2real-n2dflt"), RootHierarchyType="N2_AMAZON_MANAGED")
    std_arn = _request(ctx, acm, DomainName=_host(ctx, "sim2real-stddflt"))

    n2 = _until(
        lambda: acm.describe_certificate(CertificateArn=n2_arn)["Certificate"],
        lambda c: "Options" in c and "RootHierarchyType" in c,
        timeout_s=60,
        what="the N2 certificate record",
    )
    assert n2["Type"] == "AMAZON_ISSUED", f"N2 certificate Type was {n2['Type']!r}, expected 'AMAZON_ISSUED'"
    assert n2["RootHierarchyType"] == "N2_AMAZON_MANAGED", f"RootHierarchyType read back {n2['RootHierarchyType']!r}"
    assert n2.get("CertificateUsage") == "CLIENT_AND_SERVER_AUTH", (
        f"an omitted CertificateUsage should read CLIENT_AND_SERVER_AUTH, got {n2.get('CertificateUsage')!r}"
    )
    assert n2["Options"].get("Export") == "ENABLED", (
        f"an N2 certificate requested without Options should be export-enabled, Options were {n2['Options']!r}"
    )

    std = _until(
        lambda: acm.describe_certificate(CertificateArn=std_arn)["Certificate"],
        lambda c: "Options" in c,
        timeout_s=60,
        what="the standard certificate record",
    )
    assert "RootHierarchyType" not in std, f"a standard certificate carried RootHierarchyType {std['RootHierarchyType']!r}"
    assert std["Options"].get("Export") == "DISABLED", (
        f"a standard public certificate requested without Options should not be export-enabled: {std['Options']!r}"
    )

    passphrase = b"sim2real-n2-pass"
    std_refusal = _refusal(lambda: acm.export_certificate(CertificateArn=std_arn, Passphrase=passphrase))
    assert std_refusal == (
        "ValidationException",
        f"Certificate ARN: {std_arn} is not an export enabled certificate",
    ), f"exporting the standard certificate gave {std_refusal!r}"
    n2_refusal = _refusal(lambda: acm.export_certificate(CertificateArn=n2_arn, Passphrase=passphrase))
    assert n2_refusal == ("ResourceNotFoundException", f"Could not find an issued certificate {n2_arn}"), (
        f"exporting the unissued N2 certificate gave {n2_refusal!r}, not the unissued export-enabled refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

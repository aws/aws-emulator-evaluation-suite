"""n2-certificate-with-export-disabled-refuses-export-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-with-export-disabled-refuses-export-rejected"
GROUP = "export"
SERVICES = ["acm"]


def _dns_host(ctx, prefix: str) -> str:
    """A unique host name under example.com, lower case and hyphen-only."""
    label = re.sub(r"[^a-z0-9-]", "-", ctx.unique_name(prefix).lower())[:60].strip("-")
    return f"{label}.example.com"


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


def _new_n2(ctx, acm, **extra) -> str:
    """Request an N2 certificate validated by DNS and register its delete."""
    arn = acm.request_certificate(
        DomainName=_dns_host(ctx, "sim2real-n2exp"),
        ValidationMethod="DNS",
        RootHierarchyType="N2_AMAZON_MANAGED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        **extra,
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException"))
    shape = rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"certificate ARN has an unexpected shape: {arn!r}"
    return arn


def _options(acm, arn: str) -> dict:
    """The certificate's Options once DescribeCertificate shows them."""
    deadline = time.monotonic() + 60
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if "Options" in cert:
            return cert["Options"]
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeCertificate showed no Options within 60s: {cert!r}")
        time.sleep(2)


def _error_of(fn):
    """``(code, message)`` raised by ``fn``; raises when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Amazon N2 certificate requested with Export DISABLED records that choice and ExportCertificate
    refuses it as not export-enabled, while its export-enabled twin is refused only as unissued.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-request.html"""
    acm = ctx.client("acm")
    locked = _new_n2(ctx, acm, Options={"Export": "DISABLED"})
    twin = _new_n2(ctx, acm)

    locked_options = _options(acm, locked)
    assert locked_options.get("Export") == "DISABLED", f"Export DISABLED read back as {locked_options!r}"
    twin_options = _options(acm, twin)
    assert twin_options.get("Export") == "ENABLED", f"the default N2 twin read back {twin_options!r}"

    secret = b"n2-locked-secret"
    got = _error_of(lambda: acm.export_certificate(CertificateArn=locked, Passphrase=secret))
    assert got == ("ValidationException", f"Certificate ARN: {locked} is not an export enabled certificate"), (
        f"exporting the export-disabled N2 certificate gave {got!r}"
    )
    twin_got = _error_of(lambda: acm.export_certificate(CertificateArn=twin, Passphrase=secret))
    assert twin_got == ("ResourceNotFoundException", f"Could not find an issued certificate {twin}"), (
        f"exporting the export-enabled N2 twin gave {twin_got!r}"
    )

    after = _options(acm, locked)
    assert after.get("Export") == "DISABLED", f"the refused export changed Options to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

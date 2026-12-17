"""request-certificate-usage-without-n2-root-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-usage-without-n2-root-rejected"
GROUP = "validation"
SERVICES = ["acm"]


def _subject(ctx) -> str:
    raw = ctx.unique_name("sim2real-usage-noroot").lower()
    return re.sub(r"[^a-z0-9-]", "-", raw)[:60].strip("-") + ".example.com"


def _drop(acm, arn: str):
    """A delete of ``arn`` that tolerates only not-found."""

    def go() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _ask(acm, host: str, **extra) -> str:
    return acm.request_certificate(
        DomainName=host, ValidationMethod="DNS", Tags=[{"Key": "sim2real", "Value": CHECK}], **extra
    )["CertificateArn"]


def _assert_arn(ctx, arn: str) -> None:
    shape = rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"unexpected certificate ARN shape {arn!r}"


def _pending_for(acm, host: str) -> list:
    """ARNs of pending standard certificates for ``host``."""
    pages = acm.get_paginator("list_certificates").paginate(CertificateStatuses=["PENDING_VALIDATION"])
    return [s["CertificateArn"] for p in pages for s in p["CertificateSummaryList"] if s.get("DomainName") == host]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CertificateUsage is accepted only with an N2 RootHierarchyType: a request naming a usage without
    one is refused with ValidationException and creates no certificate, and adding the root succeeds.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html"""
    acm = ctx.client("acm")
    host = _subject(ctx)

    try:
        stray = _ask(acm, host, CertificateUsage="CLIENT_AND_SERVER_AUTH")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(_drop(acm, stray))
        raise AssertionError(f"CertificateUsage without RootHierarchyType was accepted as {stray!r}")
    assert got == ("ValidationException", "Certificate usage CLIENT_AND_SERVER_AUTH requires an N2 root hierarchy type."), (
        f"CertificateUsage without RootHierarchyType gave {got!r}"
    )

    # A standard certificate for the same host is listed once settled: a listed one proves the read
    # would have shown a certificate the refused request made.
    standard = _ask(acm, host)
    ctx.on_cleanup(_drop(acm, standard))
    _assert_arn(ctx, standard)
    deadline = time.monotonic() + 90
    while True:
        listed = _pending_for(acm, host)
        if standard in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the standard certificate for the host never listed; saw {len(listed)} others")
        time.sleep(2)
    assert listed == [standard], f"the refused request left {len(listed) - 1} extra certificate(s) for the host"

    n2 = _ask(acm, host, CertificateUsage="CLIENT_AND_SERVER_AUTH", RootHierarchyType="N2_AMAZON_MANAGED")
    ctx.on_cleanup(_drop(acm, n2))
    _assert_arn(ctx, n2)
    deadline = time.monotonic() + 60
    while True:
        cert = acm.describe_certificate(CertificateArn=n2)["Certificate"]
        if "CertificateUsage" in cert:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the N2 certificate never showed CertificateUsage: {cert!r}")
        time.sleep(2)
    assert (cert.get("RootHierarchyType"), cert["CertificateUsage"]) == (
        "N2_AMAZON_MANAGED",
        "CLIENT_AND_SERVER_AUTH",
    ), f"the accepted request read back {cert.get('RootHierarchyType')!r}/{cert['CertificateUsage']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

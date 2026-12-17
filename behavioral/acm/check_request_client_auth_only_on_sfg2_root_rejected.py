"""request-client-auth-only-on-sfg2-root-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-client-auth-only-on-sfg2-root-rejected"
GROUP = "validation"
SERVICES = ["acm"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _name(ctx, prefix: str) -> str:
    label = re.sub(r"[^a-z0-9-]", "-", ctx.unique_name(prefix).lower())[:60].strip("-")
    return f"{label}.example.com"


def _remover(acm, arn: str):
    """Delete ``arn``; only a not-found answer counts as already gone."""

    def remove() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


def _refused(ctx, acm, **request):
    """``(code, message)`` of a RequestCertificate that must fail; a created certificate is removed."""
    try:
        arn = acm.request_certificate(ValidationMethod="DNS", Tags=_TAGS, **request)["CertificateArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(_remover(acm, arn))
    raise AssertionError(f"RequestCertificate {request!r} was accepted and created {arn!r}")


def _granted(ctx, acm, **request) -> dict:
    """Request a certificate that must succeed, register its delete and return its settled record."""
    arn = acm.request_certificate(ValidationMethod="DNS", Tags=_TAGS, **request)["CertificateArn"]
    ctx.on_cleanup(_remover(acm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", arn
    ), f"unexpected certificate ARN shape {arn!r}"
    deadline = time.monotonic() + 60
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if "RootHierarchyType" in cert and "CertificateUsage" in cert:
            return cert
        if time.monotonic() > deadline:
            raise AssertionError(f"the N2 record never showed its hierarchy and usage: {cert!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CLIENT_AUTH_ONLY is valid only on the N2_AMAZON_MANAGED root: the SFG2 root refuses it with
    ValidationException, while the same usage on N2_AMAZON_MANAGED and SFG2's default usage are kept.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-request.html"""
    acm = ctx.client("acm")
    host = _name(ctx, "sim2real-n2usage")

    client_only = _granted(
        ctx, acm, DomainName=host, RootHierarchyType="N2_AMAZON_MANAGED", CertificateUsage="CLIENT_AUTH_ONLY"
    )
    assert (client_only["RootHierarchyType"], client_only["CertificateUsage"]) == (
        "N2_AMAZON_MANAGED",
        "CLIENT_AUTH_ONLY",
    ), f"the accepted control read back {client_only['RootHierarchyType']!r}/{client_only['CertificateUsage']!r}"

    got = _refused(
        ctx, acm, DomainName=host, RootHierarchyType="N2_SFG2_AMAZON_MANAGED", CertificateUsage="CLIENT_AUTH_ONLY"
    )
    assert got == ("ValidationException", "Certificate usage CLIENT_AUTH_ONLY is not supported for root hierarchy type N2_SFG2_AMAZON_MANAGED."), (
        f"CLIENT_AUTH_ONLY on the SFG2 root gave {got!r}"
    )

    sfg2 = _granted(ctx, acm, DomainName=host, RootHierarchyType="N2_SFG2_AMAZON_MANAGED")
    assert (sfg2["RootHierarchyType"], sfg2["CertificateUsage"]) == (
        "N2_SFG2_AMAZON_MANAGED",
        "CLIENT_AND_SERVER_AUTH",
    ), f"SFG2 with its default usage read back {sfg2['RootHierarchyType']!r}/{sfg2['CertificateUsage']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

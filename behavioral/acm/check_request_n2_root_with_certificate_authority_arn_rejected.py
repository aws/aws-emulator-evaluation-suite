"""request-n2-root-with-certificate-authority-arn-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-n2-root-with-certificate-authority-arn-rejected"
GROUP = "validation"
SERVICES = ["acm"]


def _fqdn(ctx) -> str:
    stem = re.sub(r"[^a-z0-9-]", "-", ctx.unique_name("sim2real-n2-ca").lower())[:60].strip("-")
    return f"{stem}.example.com"


def _deleter(acm, arn: str):
    """Delete ``arn``; anything but not-found propagates."""

    def delete() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return delete


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RootHierarchyType cannot be combined with CertificateAuthorityArn: such a request is refused
    with ValidationException, and the same N2 request without the CA ARN is accepted.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html"""
    acm = ctx.client("acm")
    host = _fqdn(ctx)
    tagset = [{"Key": "sim2real", "Value": CHECK}]
    ca_arn = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"

    try:
        made = acm.request_certificate(
            DomainName=host,
            ValidationMethod="DNS",
            RootHierarchyType="N2_AMAZON_MANAGED",
            CertificateAuthorityArn=ca_arn,
            Tags=tagset,
        )["CertificateArn"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(_deleter(acm, made))
        raise AssertionError(f"an N2 request naming a CertificateAuthorityArn was accepted as {made!r}")
    assert got == (
        "ValidationException",
        "A root hierarchy type cannot be combined with a certificate authority ARN.",
    ), f"RootHierarchyType with CertificateAuthorityArn gave {got!r}"

    arn = acm.request_certificate(
        DomainName=host, ValidationMethod="DNS", RootHierarchyType="N2_AMAZON_MANAGED", Tags=tagset
    )["CertificateArn"]
    ctx.on_cleanup(_deleter(acm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", arn
    ), f"unexpected certificate ARN shape {arn!r}"
    deadline = time.monotonic() + 60
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if "RootHierarchyType" in cert:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted N2 certificate never showed RootHierarchyType: {cert!r}")
        time.sleep(2)
    assert (cert["RootHierarchyType"], cert["Type"]) == ("N2_AMAZON_MANAGED", "AMAZON_ISSUED"), (
        f"the accepted request read back {cert['RootHierarchyType']!r}/{cert['Type']!r}"
    )
    assert "CertificateAuthorityArn" not in cert, "the accepted N2 certificate names a certificate authority"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

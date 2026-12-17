"""request-certificate-root-hierarchy-with-private-ca-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-root-hierarchy-with-private-ca-rejected"
GROUP = "n2-certificates"
SERVICES = ["acm"]


def _cert_teardown(acm, arn: str):
    """Delete ``arn`` in cleanup, raising on anything but ResourceNotFoundException."""

    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _n2_arns(acm, domain: str) -> list[str]:
    """N2_AMAZON_MANAGED certificate ARNs listed for ``domain``, every page."""
    pages = acm.get_paginator("list_certificates").paginate(
        CertificateStatuses=["PENDING_VALIDATION"], RootHierarchyTypes=["N2_AMAZON_MANAGED"]
    )
    return [
        c["CertificateArn"]
        for page in pages
        for c in page["CertificateSummaryList"]
        if c["DomainName"] == domain
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RootHierarchyType sent together with CertificateAuthorityArn is refused with a
    ValidationException and issues nothing; the same request without the CA ARN is issued.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    """
    acm = ctx.client("acm")
    domain = ctx.unique_name("sim2real-n2pca-").lower().rstrip("-") + ".example.com"
    ca_arn = (
        f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid5(uuid.NAMESPACE_DNS, domain)}"
    )
    request = {
        "DomainName": domain,
        "ValidationMethod": "DNS",
        "RootHierarchyType": "N2_AMAZON_MANAGED",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    try:
        stray = acm.request_certificate(CertificateAuthorityArn=ca_arn, **request)["CertificateArn"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_cert_teardown(acm, stray))
        raise AssertionError("RootHierarchyType with CertificateAuthorityArn was accepted")
    assert got == (
        "ValidationException",
        "A root hierarchy type cannot be combined with a certificate authority ARN.",
    ), (
        f"RootHierarchyType with CertificateAuthorityArn was refused as {got!r}"
    )

    issued = acm.request_certificate(**request)["CertificateArn"]
    ctx.on_cleanup(_cert_teardown(acm, issued))

    deadline = time.monotonic() + 90
    listed = _n2_arns(acm, domain)
    while issued not in listed:
        assert time.monotonic() < deadline, "the N2 certificate requested without a CA never listed"
        time.sleep(2)
        listed = _n2_arns(acm, domain)
    assert listed == [issued], (
        f"{len(listed)} N2 certificates list for the domain after the refusal, expected 1"
    )
    detail = acm.describe_certificate(CertificateArn=issued)["Certificate"]
    assert (detail["Type"], "CertificateAuthorityArn" in detail) == ("AMAZON_ISSUED", False), (
        f"the issued certificate described Type {detail['Type']!r} with keys {sorted(detail)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

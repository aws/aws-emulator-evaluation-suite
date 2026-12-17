"""request-certificate-root-hierarchy-with-private-ca-arn-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-root-hierarchy-with-private-ca-arn-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_EVERY_KEY = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]


def _denial(op) -> tuple[str, str]:
    """(code, message) ``op`` is refused with; a success is itself a failure."""
    try:
        answer = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"RequestCertificate accepted a request it should refuse: {answer!r}")


def _delete_later(acm, arn: str):
    def drop() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _fetch(acm, arn: str, budget_s: float = 60.0) -> dict:
    end = time.monotonic() + budget_s
    while True:
        try:
            desc = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if desc.get("DomainName"):
                return desc
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > end:
            raise AssertionError(f"no description of the new certificate after {budget_s}s")
        time.sleep(2)


def _names_including(acm, name: str, budget_s: float = 90.0) -> set[str]:
    end = time.monotonic() + budget_s
    while True:
        names: set[str] = set()
        for hierarchy in (None, ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"]):
            # Private and public certificates list unfiltered; N2 ones only under the filter.
            kwargs = {"RootHierarchyTypes": hierarchy} if hierarchy else {}
            pages = acm.get_paginator("list_certificates").paginate(
                Includes={"keyTypes": _EVERY_KEY}, **kwargs
            )
            for page in pages:
                for summary in page["CertificateSummaryList"]:
                    names.add(summary["DomainName"])
        if name in names:
            return names
        if time.monotonic() > end:
            raise AssertionError(f"ListCertificates lacked {name!r} for {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RootHierarchyType and CertificateAuthorityArn are mutually exclusive in RequestCertificate:
    naming both is refused with nothing issued, and dropping the CA ARN makes it valid.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/certificate-types.html
    """
    acm = ctx.client("acm")
    prefix = ctx.unique_name("sim2real-n2pca-").rstrip("-").lower()
    both_domain = f"{prefix}-both.example.com"
    root_domain = f"{prefix}-root.example.com"
    tagging = [{"Key": "sim2real", "Value": CHECK}]
    # A well-formed CA ARN in the caller's own account that no CA answers to.
    ca_arn = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"

    got = _denial(
        lambda: acm.request_certificate(
            DomainName=both_domain, ValidationMethod="DNS", RootHierarchyType="N2_AMAZON_MANAGED",
            CertificateAuthorityArn=ca_arn, Tags=tagging,
        )
    )
    assert got == (
        "ValidationException",
        "A root hierarchy type cannot be combined with a certificate authority ARN.",
    ), (
        f"RootHierarchyType with CertificateAuthorityArn was refused with {got!r}"
    )

    arn = acm.request_certificate(
        DomainName=root_domain, ValidationMethod="DNS", RootHierarchyType="N2_AMAZON_MANAGED",
        Tags=tagging,
    )["CertificateArn"]
    ctx.on_cleanup(_delete_later(acm, arn))

    cert = _fetch(acm, arn)
    kind = (cert["Type"], cert.get("RootHierarchyType"))
    assert kind == ("AMAZON_ISSUED", "N2_AMAZON_MANAGED"), (
        f"the request without a CA ARN gave Type {cert['Type']!r}, "
        f"RootHierarchyType {cert.get('RootHierarchyType')!r}"
    )
    assert "CertificateAuthorityArn" not in cert, (
        "an Amazon N2 certificate reports a CertificateAuthorityArn"
    )

    names = _names_including(acm, root_domain)
    assert both_domain not in names, "the refused request is listed as a certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

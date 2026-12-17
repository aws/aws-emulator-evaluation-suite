"""request-certificate-usage-without-root-hierarchy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-usage-without-root-hierarchy-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_ALL_KEYS = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]


def _refused(call) -> tuple[str, str]:
    """The (code, message) pair ``call`` is refused with; acceptance fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the request returned {out!r}")


def _cert_cleanup(acm, arn: str):
    def remove() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return remove


def _read_back(acm, arn: str, budget_s: float = 60.0) -> dict:
    """The certificate's description, waiting out the short gap before a new one is readable."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            found = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if found.get("DomainName"):
                return found
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > stop:
            raise AssertionError(f"DescribeCertificate kept answering not-found for {budget_s}s")
        time.sleep(2)


def _domains_until(acm, wanted: str, budget_s: float = 90.0) -> set[str]:
    """Every listed DomainName, read again until ``wanted`` is among them."""
    stop = time.monotonic() + budget_s
    while True:
        seen: set[str] = set()
        # An unfiltered listing leaves N2 certificates out, so read it with and without the filter.
        for roots in ({}, {"RootHierarchyTypes": ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"]}):
            pages = acm.get_paginator("list_certificates").paginate(
                Includes={"keyTypes": _ALL_KEYS}, **roots
            )
            for page in pages:
                seen.update(item["DomainName"] for item in page["CertificateSummaryList"])
        if wanted in seen:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(
                f"{wanted!r} did not appear in ListCertificates within {budget_s}s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CertificateUsage on a request with no RootHierarchyType is refused and issues nothing;
    adding RootHierarchyType N2_AMAZON_MANAGED makes the same request valid.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    """
    acm = ctx.client("acm")
    label = ctx.unique_name("sim2real-n2use-").rstrip("-").lower()
    bare_domain = f"{label}-bare.example.com"
    n2_domain = f"{label}-n2.example.com"
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    got = _refused(
        lambda: acm.request_certificate(
            DomainName=bare_domain, ValidationMethod="DNS",
            CertificateUsage="CLIENT_AND_SERVER_AUTH", Tags=tags_,
        )
    )
    assert got == (
        "ValidationException",
        "Certificate usage CLIENT_AND_SERVER_AUTH requires an N2 root hierarchy type.",
    ), (
        f"CertificateUsage without RootHierarchyType was refused with {got!r}"
    )

    arn = acm.request_certificate(
        DomainName=n2_domain, ValidationMethod="DNS",
        CertificateUsage="CLIENT_AND_SERVER_AUTH", RootHierarchyType="N2_AMAZON_MANAGED",
        Tags=tags_,
    )["CertificateArn"]
    ctx.on_cleanup(_cert_cleanup(acm, arn))

    cert = _read_back(acm, arn)
    observed = (cert.get("RootHierarchyType"), cert.get("CertificateUsage"))
    assert observed == ("N2_AMAZON_MANAGED", "CLIENT_AND_SERVER_AUTH"), (
        f"the accepted request describes as (RootHierarchyType, CertificateUsage) {observed!r}"
    )

    listed = _domains_until(acm, n2_domain)
    assert bare_domain not in listed, "the refused request still produced a listed certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

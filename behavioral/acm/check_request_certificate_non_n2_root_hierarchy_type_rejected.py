"""request-certificate-non-n2-root-hierarchy-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-non-n2-root-hierarchy-type-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_NON_N2_ROOT = "TLS_AMAZON_MANAGED_PUBLIC"
_N2_ROOTS = ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"]
_KEY_TYPES = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {result!r}")


def _drop_certificate(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _describe(acm, arn: str, budget_s: float = 60.0) -> dict:
    """DescribeCertificate, retried while a just-requested certificate is not readable yet."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if cert.get("DomainName"):
                return cert
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"requested certificate unreadable after {budget_s}s")
        time.sleep(2)


def _listed_domains(acm) -> set[str]:
    """Domains of every certificate, N2 ones included: an unfiltered listing omits them."""
    names: set[str] = set()
    paginator = acm.get_paginator("list_certificates")
    for extra in ({}, {"RootHierarchyTypes": _N2_ROOTS}):
        for page in paginator.paginate(Includes={"keyTypes": _KEY_TYPES}, **extra):
            names.update(c["DomainName"] for c in page["CertificateSummaryList"])
    return names


def _wait_listed(acm, domain: str, budget_s: float = 90.0) -> set[str]:
    deadline = time.monotonic() + budget_s
    while True:
        names = _listed_domains(acm)
        if domain in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"ListCertificates never showed {domain!r} within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RequestCertificate refuses a RootHierarchyType outside the two Amazon N2 values and
    creates no certificate, while the same request with N2_AMAZON_MANAGED is accepted.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-n2root-").rstrip("-").lower()
    refused_domain = f"{stem}-x.example.com"
    control_domain = f"{stem}-ok.example.com"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    code, message = _refusal(
        lambda: acm.request_certificate(
            DomainName=refused_domain, ValidationMethod="DNS",
            RootHierarchyType=_NON_N2_ROOT, Tags=tag,
        )
    )
    assert (code, message) == (
        "ValidationException",
        f"Root hierarchy type {_NON_N2_ROOT} is not supported for certificate issuance.",
    ), f"RootHierarchyType {_NON_N2_ROOT} gave {(code, message)!r}"

    arn = acm.request_certificate(
        DomainName=control_domain, ValidationMethod="DNS",
        RootHierarchyType="N2_AMAZON_MANAGED", Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_drop_certificate(acm, arn))

    cert = _describe(acm, arn)
    assert cert.get("RootHierarchyType") == "N2_AMAZON_MANAGED", (
        f"the accepted certificate reports RootHierarchyType {cert.get('RootHierarchyType')!r}"
    )
    assert cert["DomainName"] == control_domain, f"DomainName is {cert['DomainName']!r}"

    names = _wait_listed(acm, control_domain)
    assert refused_domain not in names, (
        "the refused request left a certificate for its domain in ListCertificates"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

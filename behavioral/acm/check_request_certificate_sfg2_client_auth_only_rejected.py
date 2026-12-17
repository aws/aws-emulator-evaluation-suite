"""request-certificate-sfg2-client-auth-only-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-sfg2-client-auth-only-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

# ListCertificates returns N2 certificates only when asked for their hierarchies.
_N2 = ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"]
_LIST_KEYS = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]


def _rejection(fn) -> tuple[str, str]:
    """Code and message ``fn`` fails with; it must not succeed."""
    try:
        resp = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e.get("Message", "")
    raise AssertionError(f"the call should have been refused, it returned {resp!r}")


def _forget(acm, arn: str):
    def go() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _profile(acm, arn: str, budget_s: float = 60.0) -> tuple:
    """(RootHierarchyType, CertificateUsage) as DescribeCertificate reports them."""
    limit = time.monotonic() + budget_s
    while True:
        try:
            c = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if c.get("DomainName"):
                return c.get("RootHierarchyType"), c.get("CertificateUsage")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > limit:
            raise AssertionError(f"certificate not describable within {budget_s}s")
        time.sleep(2)


def _listing_with(acm, domain: str, budget_s: float = 90.0) -> set[str]:
    limit = time.monotonic() + budget_s
    while True:
        found = {
            s["DomainName"]
            for scope in ({}, {"RootHierarchyTypes": _N2})
            for page in acm.get_paginator("list_certificates").paginate(
                Includes={"keyTypes": _LIST_KEYS}, **scope
            )
            for s in page["CertificateSummaryList"]
        }
        if domain in found:
            return found
        if time.monotonic() > limit:
            raise AssertionError(f"ListCertificates did not include {domain!r} after {budget_s}s")
        time.sleep(2)


def _request(acm, ctx, domain: str, root: str, usage: str) -> str:
    arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", RootHierarchyType=root,
        CertificateUsage=usage, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_forget(acm, arn))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The Starfield G2 hierarchy refuses CLIENT_AUTH_ONLY, which N2_AMAZON_MANAGED accepts,
    while Starfield G2 with CLIENT_AND_SERVER_AUTH is accepted.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    """
    acm = ctx.client("acm")
    base = ctx.unique_name("sim2real-n2sfg-").rstrip("-").lower()
    refused = f"{base}-sfg2c.example.com"
    sfg2_both = f"{base}-sfg2b.example.com"
    amazon_client = f"{base}-n2c.example.com"

    got = _rejection(
        lambda: acm.request_certificate(
            DomainName=refused, ValidationMethod="DNS", RootHierarchyType="N2_SFG2_AMAZON_MANAGED",
            CertificateUsage="CLIENT_AUTH_ONLY", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert got == (
        "ValidationException",
        "Certificate usage CLIENT_AUTH_ONLY is not supported for root hierarchy type "
        "N2_SFG2_AMAZON_MANAGED.",
    ), (
        f"N2_SFG2_AMAZON_MANAGED with CLIENT_AUTH_ONLY was refused with {got!r}"
    )

    sfg2_arn = _request(acm, ctx, sfg2_both, "N2_SFG2_AMAZON_MANAGED", "CLIENT_AND_SERVER_AUTH")
    client_arn = _request(acm, ctx, amazon_client, "N2_AMAZON_MANAGED", "CLIENT_AUTH_ONLY")

    sfg2_profile = _profile(acm, sfg2_arn)
    assert sfg2_profile == ("N2_SFG2_AMAZON_MANAGED", "CLIENT_AND_SERVER_AUTH"), (
        f"the Starfield G2 certificate describes as {sfg2_profile!r}"
    )
    client_profile = _profile(acm, client_arn)
    assert client_profile == ("N2_AMAZON_MANAGED", "CLIENT_AUTH_ONLY"), (
        f"the client-only N2 certificate describes as {client_profile!r}"
    )

    listed = _listing_with(acm, amazon_client) | _listing_with(acm, sfg2_both)
    assert refused not in listed, "the refused combination left a certificate in ListCertificates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

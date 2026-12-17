"""sfg2-root-hierarchy-with-client-auth-only-usage-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sfg2-root-hierarchy-with-client-auth-only-usage-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_HIERARCHY = "N2_SFG2_AMAZON_MANAGED"
_REFUSED_USAGE = "CLIENT_AUTH_ONLY"


def _deleter(acm, arn):
    """Cleanup for certificate ``arn``: ResourceNotFoundException means it is already gone."""

    def delete() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return delete


def _expect_refusal(ctx, acm, attempt):
    """The (code, message) a refused RequestCertificate raises; an accepted one is cleaned up and fails."""
    try:
        made = attempt()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    ctx.on_cleanup(_deleter(acm, made["CertificateArn"]))
    raise AssertionError(f"expected a refusal, but ACM issued a certificate request: {made!r}")


def _read(acm, arn: str) -> dict:
    """Certificate detail, retrying the short window before a new request becomes readable."""
    for attempt in range(10):
        try:
            return acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2)
    raise AssertionError("unreachable")


def _sfg2_listing(acm, domain: str) -> set:
    """Every SFG2-hierarchy certificate ARN ListCertificates shows for ``domain``."""
    arns = set()
    # ListCertificates returns only RSA keys unless the request names other key types.
    pages = acm.get_paginator("list_certificates").paginate(
        RootHierarchyTypes=[_HIERARCHY], Includes={"keyTypes": ["EC_prime256v1"]}
    )
    for page in pages:
        arns.update(
            s["CertificateArn"] for s in page["CertificateSummaryList"] if s["DomainName"] == domain
        )
    return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The SFG2 hierarchy refuses CLIENT_AUTH_ONLY, because SFG2 certificates always carry server
    authentication; the same request with CLIENT_AND_SERVER_AUTH is accepted and reads back as such.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    """
    acm = ctx.client("acm")
    domain = f"{ctx.unique_name('sfg2')}.example.com"
    labels = [{"Key": "sim2real", "Value": CHECK}]

    code, message = _expect_refusal(ctx, acm, lambda: acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="EC_prime256v1",
        RootHierarchyType=_HIERARCHY, CertificateUsage=_REFUSED_USAGE, Tags=labels,
    ))
    assert code == "ValidationException", f"SFG2 with CLIENT_AUTH_ONLY answered {code!r}: {message!r}"
    expected = (
        f"Certificate usage {_REFUSED_USAGE} is not supported for root hierarchy type {_HIERARCHY}."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="EC_prime256v1",
        RootHierarchyType=_HIERARCHY, CertificateUsage="CLIENT_AND_SERVER_AUTH", Tags=labels,
    )["CertificateArn"]
    ctx.on_cleanup(_deleter(acm, arn))

    cert = _read(acm, arn)
    assert cert["RootHierarchyType"] == _HIERARCHY, (
        f"the accepted request reads back RootHierarchyType {cert.get('RootHierarchyType')!r}"
    )
    assert cert["CertificateUsage"] == "CLIENT_AND_SERVER_AUTH", (
        f"the accepted request reads back CertificateUsage {cert.get('CertificateUsage')!r}"
    )

    shown = set()
    for _ in range(20):
        shown = _sfg2_listing(acm, domain)
        if arn in shown:
            break
        time.sleep(2)
    # The refused request would sit in this listing beside the accepted one had it created anything.
    assert shown == {arn}, (
        f"SFG2 listing for the domain shows {len(shown)} certificate(s), expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

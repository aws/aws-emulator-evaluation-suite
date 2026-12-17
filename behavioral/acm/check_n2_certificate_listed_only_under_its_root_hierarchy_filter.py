"""n2-certificate-listed-only-under-its-root-hierarchy-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-listed-only-under-its-root-hierarchy-filter"
GROUP = "amazon-n2"
SERVICES = ["acm"]

# Both key types requested here; the default listing returns RSA certificates only.
_KEYS = {"keyTypes": ["RSA_2048", "EC_prime256v1"]}


def _remove(acm, arn):
    """Teardown for one certificate; ResourceNotFoundException is the only answer meaning gone."""

    def run_delete() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_delete


def _summaries(acm, **filters) -> dict:
    """ARN -> summary for every certificate one ListCertificates query returns, all pages read."""
    out = {}
    for page in acm.get_paginator("list_certificates").paginate(**filters):
        for summary in page["CertificateSummaryList"]:
            out[summary["CertificateArn"]] = summary
    return out


def _until_listed(acm, arn: str, **filters) -> dict:
    """The listing once ``arn`` appears in it; a certificate just requested lists after a short lag."""
    for _ in range(20):
        listing = _summaries(acm, **filters)
        if arn in listing:
            return listing
        time.sleep(2)
    raise AssertionError(f"a requested certificate never appeared in ListCertificates with {filters!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCertificates leaves Amazon N2 certificates out unless RootHierarchyTypes names their
    hierarchy, and that filter returns only the hierarchies it names, not public certificates, with
    every key type requested here included.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-characteristics.html
    """
    acm = ctx.client("acm")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    public_arn = acm.request_certificate(
        DomainName=f"{ctx.unique_name('pub')}.example.com",
        ValidationMethod="DNS",
        KeyAlgorithm="RSA_2048",
        Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_remove(acm, public_arn))

    n2_arn = acm.request_certificate(
        DomainName=f"{ctx.unique_name('mtls')}.example.com",
        ValidationMethod="DNS",
        KeyAlgorithm="RSA_2048",
        RootHierarchyType="N2_AMAZON_MANAGED",
        Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_remove(acm, n2_arn))

    sfg2_arn = acm.request_certificate(
        DomainName=f"{ctx.unique_name('sfg2')}.example.com",
        ValidationMethod="DNS",
        KeyAlgorithm="EC_prime256v1",
        RootHierarchyType="N2_SFG2_AMAZON_MANAGED",
        Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_remove(acm, sfg2_arn))

    # Each filter first returns its own certificate, which bounds the absences read from that query.
    sfg2_only = _until_listed(acm, sfg2_arn, RootHierarchyTypes=["N2_SFG2_AMAZON_MANAGED"], Includes=_KEYS)
    assert sfg2_only[sfg2_arn]["RootHierarchyType"] == "N2_SFG2_AMAZON_MANAGED", (
        f"the SFG2 summary reports RootHierarchyType {sfg2_only[sfg2_arn].get('RootHierarchyType')!r}"
    )
    assert n2_arn not in sfg2_only, "the N2_SFG2_AMAZON_MANAGED filter returned an N2_AMAZON_MANAGED certificate"
    assert public_arn not in sfg2_only, "the N2_SFG2_AMAZON_MANAGED filter returned the public certificate"

    n2_only = _until_listed(acm, n2_arn, RootHierarchyTypes=["N2_AMAZON_MANAGED"], Includes=_KEYS)
    assert n2_only[n2_arn]["RootHierarchyType"] == "N2_AMAZON_MANAGED", (
        f"the N2 summary reports RootHierarchyType {n2_only[n2_arn].get('RootHierarchyType')!r}"
    )
    assert sfg2_arn not in n2_only, "the N2_AMAZON_MANAGED filter returned an N2_SFG2_AMAZON_MANAGED certificate"
    assert public_arn not in n2_only, "the N2_AMAZON_MANAGED filter also returned the public certificate"

    unfiltered = _until_listed(acm, public_arn, Includes=_KEYS)
    assert n2_arn not in unfiltered, "ListCertificates without a filter returned the N2_AMAZON_MANAGED certificate"
    assert sfg2_arn not in unfiltered, "ListCertificates without a filter returned the N2_SFG2_AMAZON_MANAGED certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

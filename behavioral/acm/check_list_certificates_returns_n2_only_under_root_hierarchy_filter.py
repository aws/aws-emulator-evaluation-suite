"""list-certificates-returns-n2-only-under-root-hierarchy-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-certificates-returns-n2-only-under-root-hierarchy-filter"
GROUP = "n2-certificates"
SERVICES = ["acm"]

_N2_TYPES = ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"]


def _fresh_domain(ctx, label: str) -> str:
    """A run-unique host under example.com."""
    return ctx.unique_name(f"sim2real-{label}-").lower().rstrip("-") + ".example.com"


def _drop_cert(acm, arn: str):
    """Teardown for one certificate that raises on anything but its not-found code."""

    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _listed(acm, **filters) -> set[str]:
    """Every pending-validation certificate ARN ListCertificates returns, all pages."""
    pages = acm.get_paginator("list_certificates").paginate(
        CertificateStatuses=["PENDING_VALIDATION"], **filters
    )
    return {c["CertificateArn"] for page in pages for c in page["CertificateSummaryList"]}


def _searched(acm, hierarchy: str) -> set[str]:
    """Every ARN SearchCertificates returns for one RootHierarchyType filter, all pages."""
    found: set[str] = set()
    kwargs = {"FilterStatement": {"Filter": {"AcmCertificateMetadataFilter": {
        "RootHierarchyType": hierarchy}}}}
    while True:
        page = acm.search_certificates(**kwargs)
        found |= {r["CertificateArn"] for r in page.get("Results", [])}
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _until(read, want: set[str], what: str, *, budget_s: float = 90.0) -> set[str]:
    """Poll ``read()`` until it holds every ARN in ``want``; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if want <= got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never listed {len(want - got)} of the check's certificates")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCertificates leaves N2 certificates out unless RootHierarchyTypes names their hierarchy,
    and then returns only those, one hierarchy per value; SearchCertificates filtered by
    RootHierarchyType finds the N2 one.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-characteristics.html
    """
    acm = ctx.client("acm")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    n2_arn = acm.request_certificate(
        DomainName=_fresh_domain(ctx, "n2list"), ValidationMethod="DNS",
        RootHierarchyType="N2_AMAZON_MANAGED", Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_drop_cert(acm, n2_arn))
    sfg2_arn = acm.request_certificate(
        DomainName=_fresh_domain(ctx, "sfg2list"), ValidationMethod="DNS",
        RootHierarchyType="N2_SFG2_AMAZON_MANAGED", CertificateUsage="CLIENT_AND_SERVER_AUTH",
        Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_drop_cert(acm, sfg2_arn))
    plain_arn = acm.request_certificate(
        DomainName=_fresh_domain(ctx, "pblist"), ValidationMethod="DNS", Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_drop_cert(acm, plain_arn))

    # Each filtered read below starts once the public certificate lists unfiltered, so its
    # absence from them is a partition, not a lag; each N2 one lists under its own filter.
    unfiltered = _until(lambda: _listed(acm), {plain_arn}, "unfiltered ListCertificates")
    assert not {n2_arn, sfg2_arn} & unfiltered, (
        "unfiltered ListCertificates returned an N2 certificate"
    )
    filtered = _until(
        lambda: _listed(acm, RootHierarchyTypes=_N2_TYPES), {n2_arn, sfg2_arn},
        "ListCertificates with both N2 RootHierarchyTypes",
    )
    assert plain_arn not in filtered, (
        "ListCertificates filtered to N2 hierarchies returned the public certificate"
    )

    one_type = _until(
        lambda: _listed(acm, RootHierarchyTypes=["N2_SFG2_AMAZON_MANAGED"]), {sfg2_arn},
        "ListCertificates with RootHierarchyTypes N2_SFG2_AMAZON_MANAGED",
    )
    assert not {n2_arn, plain_arn} & one_type, (
        "a RootHierarchyTypes filter of N2_SFG2_AMAZON_MANAGED returned a certificate of"
        " another hierarchy"
    )

    searched = _until(
        lambda: _searched(acm, "N2_AMAZON_MANAGED"), {n2_arn},
        "SearchCertificates on RootHierarchyType N2_AMAZON_MANAGED",
    )
    assert plain_arn not in searched, (
        "SearchCertificates on RootHierarchyType N2_AMAZON_MANAGED returned the public certificate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

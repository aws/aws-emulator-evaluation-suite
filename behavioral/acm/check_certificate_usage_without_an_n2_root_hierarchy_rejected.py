"""certificate-usage-without-an-n2-root-hierarchy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "certificate-usage-without-an-n2-root-hierarchy-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_USAGE = "CLIENT_AUTH_ONLY"


def _undo_certificate(acm, arn):
    """A cleanup deleting certificate ``arn``; only a not-found answer counts as already gone."""

    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refused(ctx, acm, send):
    """(code, message) of a RequestCertificate expected to fail; an accepted one is deleted, then fails."""
    try:
        out = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_undo_certificate(acm, out["CertificateArn"]))
    raise AssertionError(f"RequestCertificate was accepted and minted a certificate: {out!r}")


def _describe(acm, arn: str) -> dict:
    """DescribeCertificate, retried briefly while a just-requested certificate is not yet readable."""
    for attempt in range(10):
        try:
            return acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2)
    raise AssertionError("unreachable")


def _arns_for(acm, domain: str, **filters) -> set:
    """ARNs of every listed certificate for ``domain``, across all pages."""
    found = set()
    for page in acm.get_paginator("list_certificates").paginate(**filters):
        for summary in page["CertificateSummaryList"]:
            if summary["DomainName"] == domain:
                found.add(summary["CertificateArn"])
    return found


def _listed_with(acm, domain: str, arn: str, **filters) -> set:
    """ARNs listed for ``domain`` once ``arn`` appears among them; a new certificate lists after a lag."""
    for _ in range(20):
        found = _arns_for(acm, domain, **filters)
        if arn in found:
            return found
        time.sleep(2)
    raise AssertionError(f"a requested certificate never appeared in ListCertificates with {filters!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CertificateUsage without an Amazon N2 RootHierarchyType is refused and lists no certificate for
    its domain, N2 or public; the same request naming N2_AMAZON_MANAGED is accepted and keeps the
    client-only usage it asked for.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    """
    acm = ctx.client("acm")
    domain = f"{ctx.unique_name('n2use')}.example.com"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    code, message = _refused(ctx, acm, lambda: acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="RSA_2048",
        CertificateUsage=_USAGE, Tags=tag,
    ))
    assert code == "ValidationException", f"CertificateUsage alone gave {code!r}: {message!r}"
    expected = f"Certificate usage {_USAGE} requires an N2 root hierarchy type."
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="RSA_2048",
        CertificateUsage=_USAGE, RootHierarchyType="N2_AMAZON_MANAGED", Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_undo_certificate(acm, arn))

    detail = _describe(acm, arn)
    assert detail["RootHierarchyType"] == "N2_AMAZON_MANAGED", (
        f"accepted certificate reports RootHierarchyType {detail.get('RootHierarchyType')!r}"
    )
    assert detail["CertificateUsage"] == _USAGE, (
        f"accepted certificate reports CertificateUsage {detail.get('CertificateUsage')!r}"
    )
    assert detail["Type"] == "AMAZON_ISSUED", f"accepted certificate has Type {detail.get('Type')!r}"

    # A public certificate for the same domain is the unfiltered listing's control.
    control = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", KeyAlgorithm="RSA_2048", Tags=tag,
    )["CertificateArn"]
    ctx.on_cleanup(_undo_certificate(acm, control))

    # Once each accepted request lists, the refused one would list beside it had it minted anything.
    n2_filter = {"RootHierarchyTypes": ["N2_AMAZON_MANAGED", "N2_SFG2_AMAZON_MANAGED"]}
    listed = _listed_with(acm, domain, arn, **n2_filter)
    assert listed == {arn}, f"N2 listing for the domain holds {len(listed)} certificate(s), not the 1 accepted"
    public = _listed_with(acm, domain, control)
    assert public == {control}, (
        f"the unfiltered listing holds {len(public)} certificate(s) for the domain, not the 1 public control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

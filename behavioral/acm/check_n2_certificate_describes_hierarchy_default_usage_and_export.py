"""n2-certificate-describes-hierarchy-default-usage-and-export."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-describes-hierarchy-default-usage-and-export"
GROUP = "n2-certificates"
SERVICES = ["acm"]


def _domain(ctx, label: str) -> str:
    """A fresh name under the documentation domain, unique to this run."""
    return ctx.unique_name(f"sim2real-{label}-").lower().rstrip("-") + ".example.com"


def _forget(acm, arn: str):
    """Cleanup that deletes one certificate; only its own not-found means it is gone."""

    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _ask(ctx, acm, domain: str, **extra) -> str:
    """Request a DNS-validated certificate for ``domain`` and register its delete."""
    arn = acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        **extra,
    )["CertificateArn"]
    ctx.on_cleanup(_forget(acm, arn))
    return arn


def _described(acm, arn: str, *, budget_s: float = 60.0) -> dict:
    """DescribeCertificate once the record carries its domain name, polled within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if "DomainName" in cert and "Options" in cert:
            return cert
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate record still lacks DomainName or Options: {sorted(cert)!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An N2_AMAZON_MANAGED request with no usage or options describes its hierarchy, the
    CLIENT_AND_SERVER_AUTH default and export ENABLED; a plain public certificate carries neither
    field and stays non-exportable.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-certificates.html
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-characteristics.html
    """
    acm = ctx.client("acm")
    n2_domain = _domain(ctx, "n2dflt")
    plain_domain = _domain(ctx, "n2plain")

    n2_arn = _ask(ctx, acm, n2_domain, RootHierarchyType="N2_AMAZON_MANAGED")
    plain_arn = _ask(ctx, acm, plain_domain)

    n2 = _described(acm, n2_arn)
    plain = _described(acm, plain_arn)

    assert (n2["CertificateArn"], n2["DomainName"], n2["Type"]) == (
        n2_arn, n2_domain, "AMAZON_ISSUED"
    ), f"N2 certificate described as {(n2['DomainName'], n2['Type'])!r}"
    assert n2.get("RootHierarchyType") == "N2_AMAZON_MANAGED", (
        f"N2 certificate RootHierarchyType was {n2.get('RootHierarchyType')!r}"
    )
    assert n2.get("CertificateUsage") == "CLIENT_AND_SERVER_AUTH", (
        f"N2 certificate requested without CertificateUsage described "
        f"{n2.get('CertificateUsage')!r}, expected the CLIENT_AND_SERVER_AUTH default"
    )
    n2_export = n2["Options"].get("Export")
    assert n2_export == "ENABLED", (
        f"N2 certificate requested without Options described Export {n2_export!r}, expected ENABLED"
    )

    assert (plain["DomainName"], plain["Type"]) == (plain_domain, "AMAZON_ISSUED"), (
        f"public certificate described as {(plain['DomainName'], plain['Type'])!r}"
    )
    n2_only = {k: plain[k] for k in ("RootHierarchyType", "CertificateUsage") if k in plain}
    assert n2_only == {}, f"a public certificate described N2-only fields {n2_only!r}"
    plain_export = plain["Options"].get("Export")
    assert plain_export == "DISABLED", (
        f"public certificate requested without Options described Export {plain_export!r}, "
        f"expected DISABLED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

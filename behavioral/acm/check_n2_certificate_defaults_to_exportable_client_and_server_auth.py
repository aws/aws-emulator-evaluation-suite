"""n2-certificate-defaults-to-exportable-client-and-server-auth."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-certificate-defaults-to-exportable-client-and-server-auth"
GROUP = "amazon-n2"
SERVICES = ["acm"]


def _cleanup_for(acm, arn):
    """Deletes certificate ``arn`` at teardown and raises on anything but ResourceNotFoundException."""

    def go() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _detail(acm, arn: str) -> dict:
    """DescribeCertificate for a fresh request, which can answer not-found for a few seconds."""
    for attempt in range(10):
        try:
            return acm.describe_certificate(CertificateArn=arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Amazon N2 request that omits Export and CertificateUsage stores Export ENABLED and
    CLIENT_AND_SERVER_AUTH, an explicit Export DISABLED is kept, and a public request stays DISABLED.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-amazon-n2-characteristics.html
    """
    acm = ctx.client("acm")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    def request(prefix: str, **extra) -> str:
        arn = acm.request_certificate(
            DomainName=f"{ctx.unique_name(prefix)}.example.com",
            ValidationMethod="DNS",
            KeyAlgorithm="EC_secp384r1",
            Tags=tag,
            **extra,
        )["CertificateArn"]
        ctx.on_cleanup(_cleanup_for(acm, arn))
        return arn

    defaulted = request("n2def", RootHierarchyType="N2_AMAZON_MANAGED")
    pinned = request("n2noexp", RootHierarchyType="N2_AMAZON_MANAGED", Options={"Export": "DISABLED"})
    public = request("pubdef")

    got = _detail(acm, defaulted)
    assert got["RootHierarchyType"] == "N2_AMAZON_MANAGED", (
        f"defaulted N2 request reads RootHierarchyType {got.get('RootHierarchyType')!r}"
    )
    assert got["CertificateUsage"] == "CLIENT_AND_SERVER_AUTH", (
        f"omitted CertificateUsage was stored as {got.get('CertificateUsage')!r}"
    )
    assert got["Options"]["Export"] == "ENABLED", (
        f"an N2 request without Export stored Export {got['Options'].get('Export')!r}"
    )
    assert got["KeyAlgorithm"] == "EC-secp384r1", f"key algorithm read back {got.get('KeyAlgorithm')!r}"

    kept = _detail(acm, pinned)
    assert kept["Options"]["Export"] == "DISABLED", (
        f"an N2 request with Export DISABLED stored Export {kept['Options'].get('Export')!r}"
    )

    plain = _detail(acm, public)
    assert plain["Options"]["Export"] == "DISABLED", (
        f"a public request without Export stored Export {plain['Options'].get('Export')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

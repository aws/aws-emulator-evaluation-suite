"""n2-request-with-p521-key-algorithm-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "n2-request-with-p521-key-algorithm-rejected"
GROUP = "amazon-n2"
SERVICES = ["acm"]

_ROOT = "N2_AMAZON_MANAGED"
_KEY_TYPES = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]


def _drop_cert(acm, arn: str):
    """Cleanup that deletes ``arn``; only ResourceNotFoundException means it is already gone."""

    def drop() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _assert_arn(ctx, arn: str) -> None:
    """``arn`` has the documented ACM certificate ARN form for this account and Region."""
    form = rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]+"
    assert re.fullmatch(form, arn), f"RequestCertificate returned {arn!r}, not a certificate ARN"


def _refusal(ctx, acm, send) -> tuple[str, str]:
    """(code, message) of a RequestCertificate that must fail; an accepted one is deleted and fails."""
    try:
        out = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_drop_cert(acm, out["CertificateArn"]))
    raise AssertionError(f"RequestCertificate accepted a request it should refuse: {out!r}")


def _detail(acm, arn: str, budget_s: float = 60.0) -> dict:
    """DescribeCertificate of a just-requested certificate, read again until it shows KeyAlgorithm."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            if cert.get("KeyAlgorithm"):
                return cert
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > stop:
            raise AssertionError(f"DescribeCertificate showed no KeyAlgorithm for {budget_s}s")
        time.sleep(2)


def _arns_for(acm, domain: str, **filters) -> set[str]:
    """Every certificate ARN ListCertificates shows for ``domain`` under ``filters``, all pages."""
    found: set[str] = set()
    pages = acm.get_paginator("list_certificates").paginate(
        Includes={"keyTypes": _KEY_TYPES}, **filters
    )
    for page in pages:
        for item in page["CertificateSummaryList"]:
            if item["DomainName"] == domain:
                found.add(item["CertificateArn"])
    return found


def _listed_until(acm, domain: str, arns: set[str], budget_s: float = 90.0, **filters) -> set[str]:
    """The ARNs listed for ``domain`` once all of ``arns`` are among them; new ones list after a lag."""
    stop = time.monotonic() + budget_s
    while True:
        found = _arns_for(acm, domain, **filters)
        if arns <= found:
            return found
        if time.monotonic() > stop:
            raise AssertionError(f"the accepted certificates never all listed under {filters!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Amazon N2 request refuses EC_secp521r1 and lists nothing for it, while the same N2 request
    with EC_prime256v1 or EC_secp384r1 is accepted and describes the algorithm it asked for.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RequestCertificate.html
    """
    acm = ctx.client("acm")
    domain = ctx.unique_name("sim2real-n2key-").rstrip("-").lower() + ".example.com"
    label = [{"Key": "sim2real", "Value": CHECK}]

    got = _refusal(ctx, acm, lambda: acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", RootHierarchyType=_ROOT,
        KeyAlgorithm="EC_secp521r1", Tags=label,
    ))
    assert got == (
        "ValidationException",
        f"Key algorithm EC_secp521r1 is not supported for root hierarchy type {_ROOT}.",
    ), f"an N2 request with EC_secp521r1 was refused as {got!r}"

    accepted = {}
    for asked, described in (("EC_prime256v1", "EC-prime256v1"), ("EC_secp384r1", "EC-secp384r1")):
        arn = acm.request_certificate(
            DomainName=domain, ValidationMethod="DNS", RootHierarchyType=_ROOT,
            KeyAlgorithm=asked, Tags=label,
        )["CertificateArn"]
        ctx.on_cleanup(_drop_cert(acm, arn))
        _assert_arn(ctx, arn)
        assert arn not in accepted.values(), f"the N2 {asked} request returned an ARN already issued"
        cert = _detail(acm, arn)
        seen = (cert.get("RootHierarchyType"), cert.get("KeyAlgorithm"))
        assert seen == (_ROOT, described), f"the N2 {asked} request describes as {seen!r}"
        accepted[asked] = arn

    # Had the refused request minted a certificate, it would list beside the two accepted ones.
    want = set(accepted.values())
    listed = _listed_until(acm, domain, want, RootHierarchyTypes=[_ROOT])
    assert listed == want, (
        f"{len(listed)} N2 certificates list for the domain, expected the {len(want)} accepted ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

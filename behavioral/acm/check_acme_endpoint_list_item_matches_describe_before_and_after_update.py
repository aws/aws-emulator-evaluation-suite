"""acme-endpoint-list-item-matches-describe-before-and-after-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-endpoint-list-item-matches-describe-before-and-after-update"
GROUP = "consistency"
SERVICES = ["acm"]

_FIELDS = (
    "AcmeEndpointArn", "AuthorizationBehavior", "CertificateAuthority", "CertificateTags",
    "Contact", "CreatedAt", "EndpointUrl", "FailureReason", "Status", "UpdatedAt",
)
_CA = {"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048", "EC_prime256v1"]}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (min(left - 60, cap) if left else cap)


def _listed(acm, arn: str) -> dict | None:
    """The ListAcmeEndpoints item for ``arn`` across every page, or None."""
    token = None
    for _ in range(100):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = acm.list_acme_endpoints(**kwargs)
        for item in resp["AcmeEndpoints"]:
            if item["AcmeEndpointArn"] == arn:
                return item
        token = resp.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListAcmeEndpoints kept returning a NextToken after 100 pages")


def _agreeing_views(ctx, acm, arn: str, want: dict) -> tuple[dict, dict]:
    """Poll Describe and List until both show ``want`` and agree on every summary field."""
    deadline = _deadline(ctx, 180)
    while True:
        described = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
        listed = _listed(acm, arn)
        if described["Status"] == "FAILED":
            raise AssertionError(f"the endpoint reached FAILED: {described.get('FailureReason')!r}")
        settled = listed is not None and all(
            described.get(k) == v and listed.get(k) == v for k, v in want.items()
        )
        if settled and all(listed.get(f) == described.get(f) for f in _FIELDS):
            return described, listed
        if time.monotonic() > deadline:
            diff = {f: (listed.get(f), described.get(f)) for f in _FIELDS
                    if listed is not None and listed.get(f) != described.get(f)}
            raise AssertionError(
                f"List and Describe never agreed on {sorted(want)}={want!r}; listed={listed is not None}, "
                f"differing fields (list, describe)={diff!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListAcmeEndpoints item and DescribeAcmeEndpoint report the same values for every summary
    field of one endpoint, both as created and after UpdateAcmeEndpoint changes its Contact; an
    ACTIVE endpoint lists no FailureReason, a bounded absence.
    """
    acm = ctx.client("acm")
    cert_tags = [{"Key": "team", "Value": ctx.unique_name("issued-")}]
    arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority=_CA,
        Contact="NOT_REQUIRED",
        CertificateTags=cert_tags,
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-rel-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=arn), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+", arn
    ), f"CreateAcmeEndpoint returned an ARN of unexpected shape: {arn!r}"

    before, listed = _agreeing_views(ctx, acm, arn, {"Status": "ACTIVE", "Contact": "NOT_REQUIRED"})
    assert listed["CertificateTags"] == cert_tags, (
        f"CertificateTags listed as {listed.get('CertificateTags')!r}, expected {cert_tags!r}"
    )
    assert listed["CertificateAuthority"] == _CA, (
        f"CertificateAuthority listed as {listed.get('CertificateAuthority')!r}, expected {_CA!r}"
    )
    assert listed["AuthorizationBehavior"] == "PRE_APPROVED", (
        f"AuthorizationBehavior listed as {listed.get('AuthorizationBehavior')!r}"
    )
    assert "FailureReason" not in listed, f"an ACTIVE endpoint listed a FailureReason: {listed['FailureReason']!r}"
    assert listed["EndpointUrl"], f"an ACTIVE endpoint listed no EndpointUrl: {listed!r}"

    acm.update_acme_endpoint(AcmeEndpointArn=arn, Contact="REQUIRED")
    after, listed_after = _agreeing_views(ctx, acm, arn, {"Status": "ACTIVE", "Contact": "REQUIRED"})
    assert listed_after["CreatedAt"] == before["CreatedAt"], (
        f"CreatedAt moved on update: {before['CreatedAt']!r} -> {listed_after['CreatedAt']!r}"
    )
    assert listed_after["UpdatedAt"] > before["UpdatedAt"], (
        f"UpdatedAt did not advance on update: {before['UpdatedAt']!r} -> {listed_after['UpdatedAt']!r}"
    )
    assert listed_after["EndpointUrl"] == before["EndpointUrl"], "the EndpointUrl changed when only Contact was updated"
    assert after["CertificateTags"] == cert_tags, (
        f"CertificateTags after update were {after.get('CertificateTags')!r}, expected {cert_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

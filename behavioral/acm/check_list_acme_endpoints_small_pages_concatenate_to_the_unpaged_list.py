"""list-acme-endpoints-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-acme-endpoints-small-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["acm"]

_ENDPOINTS = 3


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


def _delete_endpoint(acm, arn: str) -> None:
    """Delete one endpoint, waiting out a ConflictException while it is still busy."""
    delay = 1.0
    for _ in range(8):
        try:
            acm.delete_acme_endpoint(AcmeEndpointArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    acm.delete_acme_endpoint(AcmeEndpointArn=arn)


def _await_active(ctx, acm, arns: list[str]) -> None:
    """Poll every endpoint until each reports ACTIVE; FAILED stops the wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 300) if left else 300)
    pending = set(arns)
    while pending:
        for arn in sorted(pending):
            ep = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
            if ep["Status"] == "FAILED":
                raise AssertionError(f"an endpoint reached FAILED: {ep.get('FailureReason')!r}")
            if ep["Status"] == "ACTIVE":
                pending.discard(arn)
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} endpoint(s) never reached ACTIVE")
        time.sleep(2)


def _pages(acm, **kwargs) -> list[list[str]]:
    """Every page of ListAcmeEndpoints as a list of ARNs, following NextToken to the end."""
    pages: list[list[str]] = []
    token = None
    for _ in range(200):
        call = dict(kwargs)
        if token:
            call["NextToken"] = token
        resp = acm.list_acme_endpoints(**call)
        pages.append([e["AcmeEndpointArn"] for e in resp["AcmeEndpoints"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListAcmeEndpoints kept returning a NextToken after 200 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAcmeEndpoints read one or two items at a time yields pages within MaxResults whose
    concatenation holds each of the caller's endpoints exactly once, matching the unpaged list.
    """
    acm = ctx.client("acm")
    shape = re.compile(rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+")

    own: list[str] = []
    for i in range(_ENDPOINTS):
        arn = acm.create_acme_endpoint(
            AuthorizationBehavior="PRE_APPROVED",
            CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
            Contact="NOT_REQUIRED",
            Tags=[{"Key": "sim2real", "Value": ctx.unique_name(f"sim2real-acme-page{i}-")}],
        )["AcmeEndpointArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_endpoint(acm, a), "ResourceNotFoundException"))
        assert shape.fullmatch(arn), f"CreateAcmeEndpoint returned an ARN of unexpected shape: {arn!r}"
        own.append(arn)
    assert len(set(own)) == _ENDPOINTS, f"three creates returned {len(set(own))} distinct ARNs"
    _await_active(ctx, acm, own)

    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 120) if left else 120)
    while True:
        unpaged = [a for page in _pages(acm) for a in page]
        if set(own) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            missing = len(set(own) - set(unpaged))
            raise AssertionError(f"{missing} of the {_ENDPOINTS} created endpoints never appeared in ListAcmeEndpoints")
        time.sleep(2)
    unpaged_own = Counter(a for a in unpaged if a in own)

    for size in (1, 2):
        pages = _pages(acm, MaxResults=size)
        oversized = [len(p) for p in pages if len(p) > size]
        assert not oversized, f"MaxResults={size} returned pages of sizes {oversized}"
        flat = [a for page in pages for a in page]
        repeated = sorted(n for n in Counter(flat).values() if n > 1)
        assert not repeated, f"MaxResults={size}: some endpoint appeared on more than one page ({repeated})"
        paged_own = Counter(a for a in flat if a in own)
        assert paged_own == unpaged_own == Counter(own), (
            f"MaxResults={size}: own endpoints counted {sorted(paged_own.values())} paged and "
            f"{sorted(unpaged_own.values())} unpaged, expected each of {_ENDPOINTS} exactly once"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

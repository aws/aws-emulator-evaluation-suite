"""describe-network-insights-access-scopes-small-pages-concatenate-to-the-unpaged-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-network-insights-access-scopes-small-pages-concatenate-to-the-unpaged-set"
GROUP = "pagination"
SERVICES = ["ec2"]

_SCOPES = 3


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


def _walk(ec2, **request) -> list[list[str]]:
    """Every page of scope ids DescribeNetworkInsightsAccessScopes returns for ``request``."""
    pages: list[list[str]] = []
    token = None
    for _ in range(200):
        args = dict(request)
        if token:
            args["NextToken"] = token
        resp = ec2.describe_network_insights_access_scopes(**args)
        pages.append([s["NetworkInsightsAccessScopeId"] for s in resp["NetworkInsightsAccessScopes"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"paging {request!r} did not end within 200 pages")


def _converged(read, want: set[str], what: str, budget_s: float = 60.0):
    """Poll ``read()`` until its ids hold every id of ``want``; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = read()
        seen = {i for page in pages for i in page}
        if want <= seen:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {len(want - seen)} of {len(want)} created scopes never appeared")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging DescribeNetworkInsightsAccessScopes one item per page yields every created scope exactly
    once, and the pages together hold the same own scopes as the unpaged list and the read by ids.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nis-page-")
    created: list[str] = []
    for i in range(_SCOPES):
        resp = ec2.create_network_insights_access_scope(
            ClientToken=f"{label}-{i}",
            MatchPaths=[{"Destination": {"ResourceStatement": {"ResourceTypes": ["AWS::EC2::InternetGateway"]}}}],
            TagSpecifications=[{
                "ResourceType": "network-insights-access-scope",
                "Tags": [{"Key": "Name", "Value": f"{label}-{i}"}, {"Key": "sim2real", "Value": CHECK}],
            }],
        )
        scope_id = resp["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
        ctx.on_cleanup(_teardown(
            lambda sid=scope_id: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=sid),
            "InvalidNetworkInsightsAccessScopeId.NotFound",
        ))
        assert re.fullmatch(r"nis-[0-9a-f]{8,17}", scope_id), f"scope id has an unexpected shape: {scope_id!r}"
        created.append(scope_id)
    own = set(created)
    assert len(own) == _SCOPES, f"{_SCOPES} creates with distinct tokens produced {len(own)} distinct scopes"

    by_ids = _converged(lambda: _walk(ec2, NetworkInsightsAccessScopeIds=created), own, "the read by ids")
    by_ids_flat = [i for page in by_ids for i in page]
    assert sorted(by_ids_flat) == sorted(created), (
        f"the read by ids returned {len(set(by_ids_flat) & own)} own and {len(set(by_ids_flat) - own)} other scopes"
    )

    small = _converged(lambda: _walk(ec2, MaxResults=1), own, "paging the whole list")
    assert all(len(page) <= 1 for page in small), (
        f"a MaxResults=1 page held more than one scope: sizes {sorted({len(p) for p in small})!r}"
    )
    assert len(small) >= _SCOPES, f"{_SCOPES} or more scopes came back in only {len(small)} pages of one"
    small_flat = [i for page in small for i in page]
    assert len(small_flat) == len(set(small_flat)), (
        f"paging the whole list returned a scope twice: {len(small_flat)} items, {len(set(small_flat))} distinct"
    )
    mine_paged = [i for i in small_flat if i in own]
    assert sorted(mine_paged) == sorted(created), (
        f"the whole-list walk held {len(mine_paged)} own scopes, expected each of the {_SCOPES} once"
    )
    whole = _converged(lambda: _walk(ec2), own, "the unpaged whole list")
    mine_whole = sorted(i for page in whole for i in page if i in own)
    assert mine_whole == sorted(mine_paged), (
        f"the unpaged list holds {len(mine_whole)} own scopes, the one-per-page walk {len(mine_paged)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

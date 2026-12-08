"""list-distributions-by-connection-function-pages-with-marker."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-distributions-by-connection-function-pages-with-marker"
GROUP = "pagination"
SERVICES = ["cloudfront"]

# AWS managed cache policy "Managed-CachingDisabled"; viewer mTLS passthrough accepts only it.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_TAG = {"Items": [{"Key": "sim2real", "Value": CHECK}]}
_HANDLER = b"function connectionHandler(connection) {\n    connection.allow();\n}\n"


def _wait_budget(ctx, cap_s: float, floor_s: float = 60.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 30.0))


def _delete_function(cf, fn_id: str) -> None:
    try:
        etag = cf.describe_connection_function(Identifier=fn_id, Stage="DEVELOPMENT")["ETag"]
        cf.delete_connection_function(Id=fn_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _delete_distributions(ctx, cf, dist_ids: list[str]) -> None:
    """Wait for each disabled distribution to deploy, delete it and wait until it is gone."""
    deadline = time.monotonic() + _wait_budget(ctx, 1500.0)
    pending = list(dist_ids)
    while pending:
        for dist_id in list(pending):
            try:
                got = cf.get_distribution(Id=dist_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchDistribution":
                    raise
                pending.remove(dist_id)
                continue
            if got["Distribution"]["Status"] == "Deployed":
                cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} distribution(s) were not deleted in time")
        # poll-interval: a distribution takes minutes to deploy; reads are spaced to stay light.
        time.sleep(15)


def _create_distribution(ctx, cf, fn_id: str, label: str) -> str:
    config = {
        "CallerReference": ctx.unique_name(f"sim2real-cf-cfpg-{label}-"),
        "Comment": "connection function paging",
        "Enabled": False,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "site",
                    "DomainName": f"{label}.origin.example.com",
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "site",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _CACHING_DISABLED,
        },
        "ViewerMtlsConfig": {"Mode": "passthrough"},
        "ConnectionFunctionAssociation": {"Id": fn_id},
    }
    delay = 2.0
    for attempt in range(8):
        try:
            resp = cf.create_distribution_with_tags(
                DistributionConfigWithTags={"DistributionConfig": config, "Tags": _TAG}
            )
            return resp["Distribution"]["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            # A just-published function is briefly refused while its publish settles.
            if err["Code"] != "InvalidArgument" or "publish is in progress" not in err.get(
                "Message", ""
            ) or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _all_ids(cf, fn_id: str) -> set[str]:
    ids: set[str] = set()
    marker = ""
    for _ in range(20):
        page = cf.list_distributions_by_connection_function(
            ConnectionFunctionIdentifier=fn_id, Marker=marker, MaxItems=100
        )["DistributionList"]
        ids.update(item["Id"] for item in page.get("Items", []))
        marker = page.get("NextMarker", "")
        if not marker:
            return ids
    raise AssertionError("the listing never ended after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxItems=1, the distributions one connection function serves come back one per page:
    the first page is truncated with a NextMarker, and that marker returns the other distribution
    on a last page that carries no marker, so no distribution is listed twice or skipped.
    """
    cf = ctx.client("cloudfront")

    created = cf.create_connection_function(
        Name=ctx.unique_name("sim2real-cf-cfpg-"),
        ConnectionFunctionCode=_HANDLER,
        ConnectionFunctionConfig={"Comment": "connection function paging", "Runtime": "cloudfront-js-2.0"},
        Tags=_TAG,
    )
    fn_id = created["ConnectionFunctionSummary"]["Id"]
    ctx.on_cleanup(lambda: _delete_function(cf, fn_id))
    cf.publish_connection_function(Id=fn_id, IfMatch=created["ETag"])

    dist_ids: list[str] = []
    ctx.on_cleanup(lambda: _delete_distributions(ctx, cf, dist_ids))
    for label in ("one", "two"):
        dist_ids.append(_create_distribution(ctx, cf, fn_id, label))
    own = set(dist_ids)

    # The by-function index fills asynchronously; wait until both distributions are in it.
    deadline = time.monotonic() + _wait_budget(ctx, 900.0)
    seen = _all_ids(cf, fn_id)
    delay = 2.0
    while seen != own:
        if time.monotonic() > deadline:
            raise AssertionError(f"the listing for the function held {len(seen)} id(s), not both")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
        seen = _all_ids(cf, fn_id)

    first = cf.list_distributions_by_connection_function(
        ConnectionFunctionIdentifier=fn_id, MaxItems=1
    )["DistributionList"]
    first_ids = [item["Id"] for item in first.get("Items", [])]
    assert first["Quantity"] == 1 and len(first_ids) == 1, (
        f"first page with MaxItems=1 held Quantity={first['Quantity']!r}, {len(first_ids)} item(s)"
    )
    assert first["IsTruncated"] is True, f"first page IsTruncated={first['IsTruncated']!r}"
    assert first["MaxItems"] == 1, f"first page echoed MaxItems={first['MaxItems']!r}"
    marker = first.get("NextMarker")
    assert marker, f"a truncated first page carried no NextMarker: {sorted(first)!r}"
    assert first_ids[0] in own, "the first page held a distribution the check did not create"

    second = cf.list_distributions_by_connection_function(
        ConnectionFunctionIdentifier=fn_id, MaxItems=1, Marker=marker
    )["DistributionList"]
    second_ids = [item["Id"] for item in second.get("Items", [])]
    assert second["Marker"] == marker, "the second page did not echo the Marker it was sent"
    assert len(second_ids) == 1 and second_ids[0] != first_ids[0], (
        f"the second page held {len(second_ids)} item(s), repeating the first: "
        f"{bool(second_ids) and second_ids[0] == first_ids[0]!r}"
    )
    assert set(first_ids + second_ids) == own, "the two pages together did not hold both distributions"
    assert second["IsTruncated"] is False, f"last page IsTruncated={second['IsTruncated']!r}"
    assert "NextMarker" not in second, "the last page still carried a NextMarker"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

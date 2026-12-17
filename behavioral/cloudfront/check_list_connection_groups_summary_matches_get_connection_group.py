"""list-connection-groups-summary-matches-get-connection-group."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-connection-groups-summary-matches-get-connection-group"
GROUP = "representation"
SERVICES = ["cloudfront"]

# Members a ListConnectionGroups summary shares with the GetConnectionGroup body.
_SHARED = (
    "Id",
    "Name",
    "Arn",
    "RoutingEndpoint",
    "CreatedTime",
    "LastModifiedTime",
    "ETag",
    "AnycastIpListId",
    "Enabled",
    "Status",
    "IsDefault",
    "ViewerFallback",
)
_SETTLE_S = 120.0


def _summary(cf, group_id: str):
    """The ListConnectionGroups item for ``group_id``, walking every page; None when absent."""
    kwargs = {"MaxItems": 100}
    while True:
        page = cf.list_connection_groups(**kwargs)
        for item in page.get("ConnectionGroups") or []:
            if item["Id"] == group_id:
                return item
        marker = page.get("NextMarker")
        if not marker:
            return None
        kwargs["Marker"] = marker


def _pair(cf, group_id: str):
    """One Get body (with its ETag header folded in as ``ETag``) and one list summary."""
    got = cf.get_connection_group(Identifier=group_id)
    body = dict(got["ConnectionGroup"])
    body["ETag"] = got["ETag"]
    return body, _summary(cf, group_id)


def _delete_group(cf, group_id: str) -> None:
    """Disable the group if needed, then delete it with its current ETag."""
    try:
        cur = cf.get_connection_group(Identifier=group_id)
        etag = cur["ETag"]
        if cur["ConnectionGroup"]["Enabled"]:
            etag = cf.update_connection_group(Id=group_id, IfMatch=etag, Enabled=False)["ETag"]
        cf.delete_connection_group(Id=group_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A connection group's ListConnectionGroups summary carries the same Id, Arn, endpoint,
    times, ETag, flags and status that GetConnectionGroup returns for it.
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cg-sum")
    created = cf.create_connection_group(
        Name=name,
        Enabled=False,
        Ipv6Enabled=False,
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    group_id = created["ConnectionGroup"]["Id"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group(cf, gid))
    assert re.fullmatch(r"cg_[A-Za-z0-9]+", group_id), (
        f"connection group Id is not cg_ followed by alphanumerics (length {len(group_id)})"
    )

    assert created["ConnectionGroup"]["Name"] == name, (
        f"create echoed Name {created['ConnectionGroup']['Name']!r}, sent {name!r}"
    )

    # Status and LastModifiedTime may move while the group settles; poll until two reads agree.
    left = ctx.time_left()
    cap = _SETTLE_S if left is None else max(5.0, min(_SETTLE_S, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        body, summary = _pair(cf, group_id)
        assert summary is not None, "the created connection group is missing from ListConnectionGroups"
        diff = {k: (body.get(k), summary.get(k)) for k in _SHARED if body.get(k) != summary.get(k)}
        if not diff:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"list summary and Get body still differ after {cap}s: {diff!r}")
        time.sleep(2)

    assert body["Name"] == name, f"Get Name {body['Name']!r}, created {name!r}"
    assert body["Enabled"] is False and summary["Enabled"] is False, (
        f"Enabled: get {body['Enabled']!r}, list {summary['Enabled']!r}; created disabled"
    )
    assert body["IsDefault"] is False, f"a created group is not the default, got {body['IsDefault']!r}"
    arn_form = rf"arn:[^:]+:cloudfront::{ctx.account}:connection-group/{re.escape(group_id)}"
    assert re.fullmatch(arn_form, summary["Arn"]), (
        "summary Arn is not arn:<partition>:cloudfront::<account>:connection-group/<the created Id>"
    )
    assert summary["ETag"] and summary["RoutingEndpoint"], (
        f"summary ETag present={bool(summary['ETag'])}, RoutingEndpoint present={bool(summary['RoutingEndpoint'])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

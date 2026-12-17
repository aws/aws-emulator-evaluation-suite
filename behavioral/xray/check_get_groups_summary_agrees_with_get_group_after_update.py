"""get-groups-summary-agrees-with-get-group-after-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-groups-summary-agrees-with-get-group-after-update"
GROUP = "groups"
SERVICES = ["xray"]

_GROUP_GONE = ("InvalidRequestException", "Group not found")
_FIELDS = ("FilterExpression", "GroupARN", "GroupName", "InsightsConfiguration")


def _delete_group(xray, arn):
    """Delete the group by ARN; only X-Ray's own not-found answer counts as already gone."""
    try:
        xray.delete_group(GroupARN=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) != _GROUP_GONE:
            raise


def _summaries(xray, arns):
    """``{GroupARN: summary}`` for the given ARNs, read across every GetGroups page."""
    found = {}
    kwargs = {}
    for _ in range(50):
        page = xray.get_groups(**kwargs)
        for g in page["Groups"]:
            if g["GroupARN"] in arns:
                assert g["GroupARN"] not in found, f"GetGroups listed {g['GroupARN']!r} twice"
                found[g["GroupARN"]] = {k: g.get(k) for k in _FIELDS}
        if not page.get("NextToken"):
            return found
        kwargs = {"NextToken": page["NextToken"]}
    raise AssertionError("GetGroups still paging after 50 pages")


def _detail(xray, arn):
    group = xray.get_group(GroupARN=arn)["Group"]
    return {k: group.get(k) for k in _FIELDS}


def _settled(xray, want, timeout_s=60.0):
    """Poll GetGroups until its summaries equal ``want``; return them."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = _summaries(xray, set(want))
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GetGroups summaries {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each of the caller's groups, the GetGroups summary and GetGroup agree on the filter,
    ARN, name and insights settings it was created with, and still agree after an UpdateGroup.
    """
    xray = ctx.client("xray")
    base = ctx.unique_name("sim2real-grprel-")
    specs = {
        f"{base}-a": (f'service("{base}-a")',
                      {"InsightsEnabled": True, "NotificationsEnabled": True}),
        f"{base}-b": (f'responsetime > 2 AND service("{base}-b")',
                      {"InsightsEnabled": False, "NotificationsEnabled": False}),
    }
    want = {}
    for name, (expr, insights) in specs.items():
        arn = xray.create_group(
            GroupName=name, FilterExpression=expr, InsightsConfiguration=insights,
            Tags=[{"Key": "sim2real", "Value": base}],
        )["Group"]["GroupARN"]
        ctx.on_cleanup(lambda a=arn: _delete_group(xray, a))
        prefix = f"arn:{arn.split(':')[1]}:xray:{ctx.region}:{ctx.account}:group/{name}/"
        assert arn.startswith(prefix) and len(arn) > len(prefix), (
            f"GroupARN {arn!r} is not of the form {prefix}<id>"
        )
        want[arn] = {"FilterExpression": expr, "GroupARN": arn, "GroupName": name,
                     "InsightsConfiguration": insights}

    listed = _settled(xray, want)
    for arn, summary in listed.items():
        detail = _detail(xray, arn)
        assert detail == summary, f"GetGroup {detail!r} disagrees with GetGroups {summary!r}"

    arn_a = next(a for a, w in want.items() if w["GroupName"] == f"{base}-a")
    new_expr = f'service("{base}-a") AND fault'
    new_insights = {"InsightsEnabled": False, "NotificationsEnabled": False}
    xray.update_group(GroupARN=arn_a, FilterExpression=new_expr,
                      InsightsConfiguration=new_insights)
    want[arn_a] = dict(want[arn_a], FilterExpression=new_expr,
                       InsightsConfiguration=new_insights)

    listed = _settled(xray, want)
    for arn, summary in listed.items():
        detail = _detail(xray, arn)
        assert detail == summary, (
            f"after UpdateGroup, GetGroup {detail!r} disagrees with GetGroups {summary!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

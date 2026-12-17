"""create-group-notifications-without-insights-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-notifications-without-insights-rejected"
GROUP = "groups"
SERVICES = ["xray"]

_GROUP_GONE = ("InvalidRequestException", "Group not found")
_REFUSED = (
    "InvalidRequestException", "Notifications can be enabled for Insights enabled group only",
)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _delete_group(xray, name):
    """Delete the group; only X-Ray's own not-found answer counts as already gone."""
    try:
        xray.delete_group(GroupName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) != _GROUP_GONE:
            raise


def _listed(xray, name):
    """GetGroups items named ``name``, across every page."""
    found = []
    kwargs = {}
    for _ in range(50):
        page = xray.get_groups(**kwargs)
        found += [g for g in page["Groups"] if g["GroupName"] == name]
        if not page.get("NextToken"):
            return found
        kwargs = {"NextToken": page["NextToken"]}
    raise AssertionError("GetGroups still paging after 50 pages")


def _until_listed(xray, name, timeout_s=60.0):
    """Poll GetGroups until it lists ``name``; reads first and sleeps 2 s between reads."""
    deadline = time.monotonic() + timeout_s
    while True:
        found = _listed(xray, name)
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name!r} never listed by GetGroups")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateGroup refuses insights notifications on a group whose insights are off and creates
    nothing; the same name with insights on is then created with both settings enabled.
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-grpnt-")
    expr = f'service("{name}")'
    tag = [{"Key": "sim2real", "Value": name}]
    ctx.on_cleanup(lambda: _delete_group(xray, name))

    got = _refusal(lambda: xray.create_group(
        GroupName=name, FilterExpression=expr, Tags=tag,
        InsightsConfiguration={"InsightsEnabled": False, "NotificationsEnabled": True},
    ))
    assert got == _REFUSED, f"notifications without insights answered {got!r}, expected {_REFUSED!r}"

    missing = _refusal(lambda: xray.get_group(GroupName=name))
    assert missing == _GROUP_GONE, f"GetGroup after the refusal answered {missing!r}"
    listed = _listed(xray, name)
    assert listed == [], f"the refused group is listed by GetGroups: {listed!r}"

    on = {"InsightsEnabled": True, "NotificationsEnabled": True}
    created = xray.create_group(
        GroupName=name, FilterExpression=expr, Tags=tag, InsightsConfiguration=on,
    )["Group"]
    arn = created["GroupARN"]
    prefix = f"arn:{arn.split(':')[1]}:xray:{ctx.region}:{ctx.account}:group/{name}/"
    assert arn.startswith(prefix) and len(arn) > len(prefix), (
        f"GroupARN {arn!r} is not of the form {prefix}<id>"
    )

    read = xray.get_group(GroupARN=arn)["Group"]
    assert read.get("InsightsConfiguration") == on, (
        f"GetGroup insights {read.get('InsightsConfiguration')!r}, expected {on!r}"
    )
    assert (read["GroupName"], read.get("FilterExpression")) == (name, expr), (
        f"GetGroup read {read!r}"
    )
    shown = _until_listed(xray, name)
    assert [g["GroupARN"] for g in shown] == [arn], f"GetGroups lists {shown!r} for {arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""create-anomaly-monitor-tag-count-over-limit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-anomaly-monitor-tag-count-over-limit-rejected'
GROUP = 'tagging'
SERVICES = ['ce']

_USER_TAG_CAP = 50
_LIST_CAP = 200
_SPEC = {"MonitorType": "DIMENSIONAL", "MonitorDimension": "SERVICE"}
#: The refusal while the account's one dimensional SERVICE monitor exists elsewhere.
_SLOT_HELD = "Limit exceeded on dimensional spend monitor creation"


def _tag_list(count: int) -> list[dict]:
    return [{"Key": f"cc-label-{n:03d}", "Value": f"val-{n}"} for n in range(1, count + 1)]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the monitor's own not-found code means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create(ce, name: str, count: int, deadline: float) -> dict:
    """A monitor create carrying ``count`` tags, sent again while another holder has the one
    dimensional SERVICE monitor slot, until the deadline."""
    while True:
        try:
            return ce.create_anomaly_monitor(
                AnomalyMonitor={"MonitorName": name, **_SPEC}, ResourceTags=_tag_list(count)
            )
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _SLOT_HELD or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _refused_create(ctx, ce, name: str, count: int, deadline: float) -> tuple[str, str]:
    """(code, message) of a monitor create carrying ``count`` tags; a success is deleted and raises."""
    try:
        made = _create(ce, name, count, deadline)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    arn = made["MonitorArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: ce.delete_anomaly_monitor(MonitorArn=a), "UnknownMonitorException"
    ))
    raise AssertionError(f"a monitor with {count} tags was created, expected a refusal")


def _monitor_names(ce, deadline: float) -> set[str]:
    """Every monitor name in the account, paged until the token is gone."""
    names: set[str] = set()
    token = None
    while True:
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextPageToken"] = token
        page = ce.get_anomaly_monitors(**kwargs)
        names.update(m["MonitorName"] for m in page["AnomalyMonitors"])
        token = page.get("NextPageToken")
        if not token:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("GetAnomalyMonitors still had pages left when the wait ran out")


def _poll(read, done, deadline: float, what: str):
    """``read()`` until ``done`` holds for its answer; raises with the last answer at the deadline."""
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {got!r}")
        time.sleep(2)


def _rendered(tag_list: list[dict]) -> str:
    """The refused list as the length-constraint message echoes it."""
    items = ", ".join(f"ResourceTag(key={t['Key']}, value={t['Value']})" for t in tag_list)
    return f"[{items}]"


def _tag_keys_message(count: int) -> str:
    return (
        f"1 validation error detected: Value '{_rendered(_tag_list(count))}' at 'resourceTags' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_LIST_CAP}"
    ) if count > _LIST_CAP else (
        f"The resultant tag set must not have more than {_USER_TAG_CAP} user tags."
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A monitor create with 51, 200 or 201 tags is refused and makes no monitor, though the
    tag list may hold 200 entries; one with exactly 50 tags is created and reads all 50 back.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_CreateAnomalyMonitor.html
    """
    ce = ctx.client("ce")
    left = ctx.time_left()
    slot_deadline = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 120.0)))

    refused = {}
    for count in (_USER_TAG_CAP + 1, _LIST_CAP, _LIST_CAP + 1):
        name = ctx.unique_name(f"sim2real-behav-ce-tags{count}-")
        got = _refused_create(ctx, ce, name, count, slot_deadline)
        want = ("ValidationException", _tag_keys_message(count))
        assert got == want, f"a create with {count} tags answered {got!r}, expected {want!r}"
        refused[count] = name

    name = ctx.unique_name("sim2real-behav-ce-tags50-")
    arn = _create(ce, name, _USER_TAG_CAP, slot_deadline)["MonitorArn"]
    ctx.on_cleanup(_teardown(
        lambda: ce.delete_anomaly_monitor(MonitorArn=arn), "UnknownMonitorException"
    ))
    parts = arn.split(":")
    assert parts[:3] == ["arn", "aws", "ce"] and parts[4] == ctx.account, (
        f"unexpected MonitorArn shape: {len(parts)} parts, service {parts[2:3]!r}"
    )
    assert parts[5].startswith("anomalymonitor/"), f"MonitorArn resource is {parts[5:]!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 30.0)))
    want_tags = {(t["Key"], t["Value"]) for t in _tag_list(_USER_TAG_CAP)}
    got_tags = _poll(
        lambda: {(t["Key"], t["Value"])
                 for t in ce.list_tags_for_resource(ResourceArn=arn)["ResourceTags"]},
        lambda got: got == want_tags, deadline,
        f"the 50-tag monitor never read back exactly its {_USER_TAG_CAP} tags",
    )
    assert len(got_tags) == _USER_TAG_CAP, f"the monitor holds {len(got_tags)} tags"

    names = _poll(
        lambda: _monitor_names(ce, deadline), lambda got: name in got, deadline,
        f"monitor {name!r} never appeared in GetAnomalyMonitors",
    )
    leaked = sorted(n for n in refused.values() if n in names)
    assert leaked == [], f"refused creates still made monitors: {leaked!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

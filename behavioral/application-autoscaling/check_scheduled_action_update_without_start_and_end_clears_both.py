"""scheduled-action-update-without-start-and-end-clears-both."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-update-without-start-and-end-clears-both"
GROUP = "scheduled-scaling"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_DIM = "dynamodb:table:WriteCapacityUnits"
# A cron pinned to a far-future year, so no action in this check ever runs.
_FIRST_SCHEDULE = "cron(0 12 1 1 ? 2099)"
_SECOND_SCHEDULE = "cron(30 6 2 2 ? 2099)"
_START = datetime.datetime(2098, 3, 1, 0, 0, tzinfo=datetime.timezone.utc)
_END = datetime.datetime(2100, 9, 1, 0, 0, tzinfo=datetime.timezone.utc)
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _ignore_missing(undo, *codes):
    """Cleanup wrapper that treats only the named not-found codes as already done."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _wait_for(read, done, *, budget_s, what):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _make_table(ctx, ddb):
    name = ctx.unique_name("sim2real-behav-aas-sawin-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_ignore_missing(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    return name


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _by_name(aas, resource_id, names):
    found = {}
    for page in aas.get_paginator("describe_scheduled_actions").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            ScheduledActionNames=names):
        for action in page["ScheduledActions"]:
            found[action["ScheduledActionName"]] = action
    return found


def _window(action):
    return action.get("StartTime"), action.get("EndTime")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-putting a scheduled action without StartTime and EndTime deletes the stored window while
    the schedule and target action change in place; a twin re-put with the window keeps it.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScheduledAction.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = _make_table(ctx, ddb)
    resource_id = f"table/{table}"

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=1, MaxCapacity=5)
    ctx.on_cleanup(_ignore_missing(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    cleared = ctx.unique_name("sim2real-behav-sa-cleared-")
    kept = ctx.unique_name("sim2real-behav-sa-kept-")
    for name in (cleared, kept):
        aas.put_scheduled_action(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            ScheduledActionName=name, Schedule=_FIRST_SCHEDULE, StartTime=_START, EndTime=_END,
            ScalableTargetAction={"MinCapacity": 1, "MaxCapacity": 5})
        ctx.on_cleanup(_ignore_missing(
            lambda n=name: aas.delete_scheduled_action(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                ScheduledActionName=n),
            "ObjectNotFoundException"))

    first = _wait_for(lambda: _by_name(aas, resource_id, [cleared, kept]),
                      lambda got: set(got) == {cleared, kept}, budget_s=60,
                      what="both scheduled actions listed")
    for name in (cleared, kept):
        assert _window(first[name]) == (_START, _END), (
            f"{name!r} stored window {_window(first[name])!r}, expected {(_START, _END)!r}")
    cleared_arn = first[cleared]["ScheduledActionARN"]
    shape = (f"arn:aws[a-z-]*:autoscaling:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
             f":scheduledAction:{_UUID}:resource/{_NS}/{re.escape(resource_id)}"
             f":scheduledActionName/{re.escape(cleared)}")
    assert re.fullmatch(shape, cleared_arn), (
        f"the ScheduledActionARN of {cleared!r} is not a scheduledAction ARN of this Region and "
        f"account naming its resource and action name ({len(cleared_arn)} characters)")

    new_action = {"MinCapacity": 2, "MaxCapacity": 4}
    aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        ScheduledActionName=cleared, Schedule=_SECOND_SCHEDULE, ScalableTargetAction=new_action)
    aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        ScheduledActionName=kept, Schedule=_SECOND_SCHEDULE, StartTime=_START, EndTime=_END,
        ScalableTargetAction=new_action)

    after = _wait_for(
        lambda: _by_name(aas, resource_id, [cleared, kept]),
        lambda got: set(got) == {cleared, kept} and all(
            a["Schedule"] == _SECOND_SCHEDULE for a in got.values()),
        budget_s=60, what="both updates read back with the second schedule")

    for name in (cleared, kept):
        assert after[name]["ScalableTargetAction"] == new_action, (
            f"{name!r} target action reads {after[name]['ScalableTargetAction']!r}, "
            f"expected {new_action!r}")
    assert _window(after[cleared]) == (None, None), (
        f"the re-put that named no window still stores {_window(after[cleared])!r}")
    assert _window(after[kept]) == (_START, _END), (
        f"the twin re-put that named the window stores {_window(after[kept])!r}, "
        f"expected {(_START, _END)!r}")
    assert after[cleared]["ScheduledActionARN"] == cleared_arn, (
        "the re-put minted a different ScheduledActionARN instead of updating the action in place")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

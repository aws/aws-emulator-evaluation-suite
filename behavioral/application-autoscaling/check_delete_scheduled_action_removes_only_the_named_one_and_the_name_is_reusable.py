"""delete-scheduled-action-removes-only-the-named-one-and-the-name-is-reusable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-scheduled-action-removes-only-the-named-one-and-the-name-is-reusable"
GROUP = "scheduled-scaling"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_DIM = "dynamodb:table:ReadCapacityUnits"
_GONE_SCHEDULE = "at(2099-04-10T08:00:00)"
_STAYS_SCHEDULE = "at(2099-05-20T09:30:00)"
_REUSED_SCHEDULE = "at(2099-07-01T17:45:00)"


def _undo(fn, *gone_codes):
    """A cleanup that is done when ``fn`` succeeds or answers one of ``gone_codes``."""
    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _settle(read, ok, *, budget_s, what):
    """Re-read until ``ok`` holds, raising with the final read once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _table(ctx, ddb):
    name = ctx.unique_name("sim2real-behav-aas-dsa-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: _remove_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    return name


def _remove_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _actions(aas, resource_id):
    out = {}
    for page in aas.get_paginator("describe_scheduled_actions").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM):
        for item in page["ScheduledActions"]:
            out[item["ScheduledActionName"]] = item
    return out


def _view(item):
    return item["Schedule"], item["ScalableTargetAction"], item["ScheduledActionARN"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteScheduledAction removes only the named action: its sibling on the same target stays
    unchanged, a repeat delete is refused as not found, and the name can be put again afresh.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeleteScheduledAction.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = _table(ctx, ddb)
    resource_id = f"table/{table}"

    target_arn = aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        MinCapacity=1, MaxCapacity=6)["ScalableTargetARN"]
    ctx.on_cleanup(_undo(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))
    shape = re.fullmatch(
        rf"arn:aws[a-z-]*:application-autoscaling:{re.escape(ctx.region)}:{ctx.account}"
        r":scalable-target/[0-9a-f]*([0-9a-f]{32})", target_arn)
    assert shape, f"RegisterScalableTarget returned an ARN of an unexpected form ({len(target_arn)} chars)"
    hex32 = shape.group(1)
    # Error messages name the target by the UUID its ARN ends with, written in 8-4-4-4-12 groups.
    target_uuid = "-".join((hex32[:8], hex32[8:12], hex32[12:16], hex32[16:20], hex32[20:]))

    gone = ctx.unique_name("sim2real-behav-sa-gone-")
    stays = ctx.unique_name("sim2real-behav-sa-stays-")
    for name, schedule, bounds in ((gone, _GONE_SCHEDULE, {"MinCapacity": 2, "MaxCapacity": 6}),
                                   (stays, _STAYS_SCHEDULE, {"MinCapacity": 1, "MaxCapacity": 3})):
        aas.put_scheduled_action(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            ScheduledActionName=name, Schedule=schedule, ScalableTargetAction=bounds)
        ctx.on_cleanup(_undo(
            lambda n=name: aas.delete_scheduled_action(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                ScheduledActionName=n),
            "ObjectNotFoundException"))

    before = _settle(lambda: _actions(aas, resource_id), lambda a: set(a) == {gone, stays},
                     budget_s=60, what="both scheduled actions listed on the target")
    stays_before = _view(before[stays])
    gone_arn = before[gone]["ScheduledActionARN"]
    partition = target_arn.split(":", 2)[1]
    assert gone_arn == (
        f"arn:{partition}:autoscaling:{ctx.region}:{ctx.account}:scheduledAction:{target_uuid}"
        f":resource/{_NS}/{resource_id}:scheduledActionName/{gone}"), (
        "the scheduled action ARN does not name the target UUID, resource and action name")

    aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                ScalableDimension=_DIM, ScheduledActionName=gone)
    after = _settle(lambda: _actions(aas, resource_id), lambda a: set(a) == {stays},
                    budget_s=60, what="only the sibling action left on the target")
    assert _view(after[stays]) == stays_before, (
        f"deleting {gone!r} changed its sibling from {stays_before!r} to {_view(after[stays])!r}")

    code, message = _refusal(lambda: aas.delete_scheduled_action(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        ScheduledActionName=gone))
    assert (code, message) == (
        "ObjectNotFoundException",
        f"No scheduled action found for service namespace: {_NS}, scalable target ID: "
        f"{target_uuid}, scheduled action name: {gone}"), (
        f"a repeat delete of the removed action answered {code!r}: {message!r}")

    aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        ScheduledActionName=gone, Schedule=_REUSED_SCHEDULE,
        ScalableTargetAction={"MinCapacity": 3, "MaxCapacity": 5})
    final = _settle(lambda: _actions(aas, resource_id), lambda a: set(a) == {gone, stays},
                    budget_s=60, what="the reused name listed beside its sibling")
    assert (final[gone]["Schedule"], final[gone]["ScalableTargetAction"]) == (
        _REUSED_SCHEDULE, {"MinCapacity": 3, "MaxCapacity": 5}), (
        f"the reused name reads back {_view(final[gone])[:2]!r}, not the values of the new put")
    assert final[gone]["ScheduledActionARN"] == gone_arn, (
        "the action put again under the deleted name reads back a different ScheduledActionARN")
    assert _view(final[stays]) == stays_before, (
        f"re-putting {gone!r} changed its sibling to {_view(final[stays])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

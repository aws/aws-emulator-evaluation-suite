"""scheduled-action-deleted-on-one-table-stays-on-the-other."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-deleted-on-one-table-stays-on-the-other"
GROUP = "scheduled-actions"
SERVICES = ["application-autoscaling"]

_DIM = "dynamodb:table:WriteCapacityUnits"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises itself if the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _gone_ok(undo, *missing_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise
    return run_undo


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)


def _target_uuid(ctx, target_arn):
    """The scalable target's id, in UUID form: the last 32 of the 36 hex digits its ARN ends in."""
    match = re.fullmatch(
        rf"arn:[^:]+:application-autoscaling:{re.escape(ctx.region)}:{ctx.account}:"
        r"scalable-target/[0-9a-f]{4}(?P<id>[0-9a-f]{32})", target_arn)
    assert match, "the ScalableTargetARN is not of the documented scalable-target form"
    return str(uuid.UUID(hex=match["id"]))


def _actions(aas, resource_id):
    pages = aas.get_paginator("describe_scheduled_actions").paginate(
        ServiceNamespace="dynamodb", ResourceId=resource_id, ScalableDimension=_DIM)
    return [(a["ScheduledActionName"], a["Schedule"], a["ScalableTargetAction"])
            for page in pages for a in page["ScheduledActions"]]


def _settle(aas, resource_id, want, what, budget_s=60.0):
    """Read the target's scheduled actions until they equal ``want``; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    seen = _actions(aas, resource_id)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {budget_s}s, expected {want!r}")
        time.sleep(2)
        seen = _actions(aas, resource_id)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A scheduled action name belongs to one scalable target: deleting it on one table leaves the
    same-named action on another table intact, and a repeat delete on the first is not found.
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    targets = {}
    for label in ("first", "second"):
        table = ctx.unique_name(f"sim2real-aas-sa{label}-")
        ddb.create_table(
            TableName=table, BillingMode="PROVISIONED",
            AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
            ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
            Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_gone_ok(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
        targets[label] = f"table/{table}"
    for resource_id in targets.values():
        ddb.get_waiter("table_exists").wait(TableName=resource_id.split("/", 1)[1],
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ids = {}
    for label, resource_id in targets.items():
        arn = aas.register_scalable_target(
            ServiceNamespace="dynamodb", ResourceId=resource_id, ScalableDimension=_DIM,
            MinCapacity=1, MaxCapacity=4)["ScalableTargetARN"]
        ctx.on_cleanup(_gone_ok(lambda r=resource_id: aas.deregister_scalable_target(
            ServiceNamespace="dynamodb", ResourceId=r, ScalableDimension=_DIM),
            "ObjectNotFoundException"))
        ids[label] = _target_uuid(ctx, arn)
    assert ids["first"] != ids["second"], "two tables' targets share one scalable target id"

    name = ctx.unique_name("sim2real-aas-nightly-")
    schedules = {"first": ("cron(10 2 * * ? *)", {"MinCapacity": 1, "MaxCapacity": 2}),
                 "second": ("cron(40 4 * * ? *)", {"MinCapacity": 2, "MaxCapacity": 4})}
    for label, (schedule, bounds) in schedules.items():
        aas.put_scheduled_action(
            ServiceNamespace="dynamodb", ResourceId=targets[label], ScalableDimension=_DIM,
            ScheduledActionName=name, Schedule=schedule, ScalableTargetAction=bounds)
        ctx.on_cleanup(_gone_ok(lambda r=targets[label]: aas.delete_scheduled_action(
            ServiceNamespace="dynamodb", ResourceId=r, ScalableDimension=_DIM,
            ScheduledActionName=name), "ObjectNotFoundException"))
    for label, (schedule, bounds) in schedules.items():
        _settle(aas, targets[label], [(name, schedule, bounds)],
                f"the {label} table listing its own action")

    aas.delete_scheduled_action(ServiceNamespace="dynamodb", ResourceId=targets["first"],
                                ScalableDimension=_DIM, ScheduledActionName=name)
    _settle(aas, targets["first"], [], "the deleted action leaving the first table")
    schedule, bounds = schedules["second"]
    _settle(aas, targets["second"], [(name, schedule, bounds)],
            "the second table keeping its action after the first table's delete")

    got = _refusal(lambda: aas.delete_scheduled_action(
        ServiceNamespace="dynamodb", ResourceId=targets["first"], ScalableDimension=_DIM,
        ScheduledActionName=name))
    assert got == ("ObjectNotFoundException",
                   f"No scheduled action found for service namespace: dynamodb, scalable target "
                   f"ID: {ids['first']}, scheduled action name: {name}"), (
        f"a repeat delete on the first table gave {got!r}")
    _settle(aas, targets["second"], [(name, schedule, bounds)],
            "the second table keeping its action after the refused repeat delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

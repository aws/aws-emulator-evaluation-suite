"""delete-scheduled-action-then-reuse-of-its-name-applies-only-the-new-action."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-scheduled-action-then-reuse-of-its-name-applies-only-the-new-action"
GROUP = "scheduled-actions"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_DIM = "dynamodb:table:ReadCapacityUnits"
_LEAD_S = 75


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name):
    """Delete the table, waiting out an update that holds it; only not-found means gone."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


def _at(seconds_ahead):
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds_ahead)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _put(aas, resource_id, name, schedule, floor):
    aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                             ScheduledActionName=name, Schedule=schedule,
                             ScalableTargetAction={"MinCapacity": floor, "MaxCapacity": 5})


def _actions(aas, resource_id, name):
    return [(a["Schedule"], a["ScalableTargetAction"].get("MinCapacity"))
            for a in aas.describe_scheduled_actions(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                ScheduledActionNames=[name])["ScheduledActions"]]


# timing:real-time — schedule: 75 s https://docs.aws.amazon.com/autoscaling/application/userguide/create-scheduled-actions.html
@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """After DeleteScheduledAction, a new action under the same name is the only one stored and,
    when it fires, sets the table to its own floor, never the deleted action's.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeleteScheduledAction.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")

    table = ctx.unique_name("sim2real-aas-sareuse-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    resource_id = f"table/{table}"
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=1, MaxCapacity=5)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    name = ctx.unique_name("sim2real-aas-floor-")
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                            ScalableDimension=_DIM, ScheduledActionName=name),
        "ObjectNotFoundException"))
    old_schedule = _at(_LEAD_S)
    _put(aas, resource_id, name, old_schedule, 3)
    aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                ScalableDimension=_DIM, ScheduledActionName=name)

    new_schedule = _at(_LEAD_S)
    _put(aas, resource_id, name, new_schedule, 2)
    stored = _actions(aas, resource_id, name)
    settle = time.monotonic() + 30
    while stored != [(new_schedule, 2)] and time.monotonic() < settle:
        time.sleep(2)
        stored = _actions(aas, resource_id, name)
    assert stored == [(new_schedule, 2)], (
        f"the name lists {stored!r}; expected only the new action {(new_schedule, 2)!r}")

    left = ctx.time_left()
    budget_s = 240.0 if left is None else max(30.0, min(240.0, left - 60))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        done = [a for page in aas.get_paginator("describe_scaling_activities").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM)
            for a in page["ScalingActivities"] if a["StatusCode"] == "Successful"]
        reads = ddb.describe_table(TableName=table)["Table"]["ProvisionedThroughput"][
            "ReadCapacityUnits"]
        if done and reads != 1:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no completed scaling of the table within {budget_s:.0f}s; "
                                 f"{len(done)} successful activities, read capacity {reads}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert reads == 2, (f"the scheduled action moved read capacity to {reads}; the action "
                        "stored under the name sets a floor of 2, the deleted one 3")
    bounds = [(t["MinCapacity"], t["MaxCapacity"]) for t in aas.describe_scalable_targets(
        ServiceNamespace=_NS, ResourceIds=[resource_id],
        ScalableDimension=_DIM)["ScalableTargets"]]
    assert bounds == [(2, 5)], f"the target bounds read {bounds!r}; expected the new action's (2, 5)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

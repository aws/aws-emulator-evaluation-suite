"""scalable-target-and-scheduled-action-read-back-each-member-set."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scalable-target-and-scheduled-action-read-back-each-member-set"
GROUP = "round-trip"
SERVICES = ["application-autoscaling"]

NAMESPACE = "dynamodb"
WRITE_DIM = "dynamodb:table:WriteCapacityUnits"
READ_DIM = "dynamodb:table:ReadCapacityUnits"


def _teardown(undo, *not_found: str):
    """A cleanup that treats only the named not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done`` holds on the answer; raises naming the last answer."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {cap:.0f}s; last read {seen!r}")
        time.sleep(2)


def _targets_of(aas, table: str):
    found = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
        ServiceNamespace=NAMESPACE, ResourceIds=[f"table/{table}"]
    ):
        found.extend(page["ScalableTargets"])
    return {t["ScalableDimension"]: t for t in found}


def _actions_of(aas, table: str, names):
    found = []
    for page in aas.get_paginator("describe_scheduled_actions").paginate(
        ServiceNamespace=NAMESPACE, ResourceId=f"table/{table}", ScheduledActionNames=names
    ):
        found.extend(page["ScheduledActions"])
    return {a["ScheduledActionName"]: a for a in found}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member RegisterScalableTarget and PutScheduledAction set reads back unchanged from
    DescribeScalableTargets and DescribeScheduledActions, and members a request left out stay out.
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = ctx.unique_name("sim2real-aas-rt-")
    resource_id = f"table/{table}"

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    # The two dimensions carry opposite suspension flags, so each flag is read in both values.
    registered = {
        WRITE_DIM: {
            "MinCapacity": 1,
            "MaxCapacity": 3,
            "SuspendedState": {
                "DynamicScalingInSuspended": True,
                "DynamicScalingOutSuspended": False,
                "ScheduledScalingSuspended": True,
            },
        },
        READ_DIM: {
            "MinCapacity": 1,
            "MaxCapacity": 2,
            "SuspendedState": {
                "DynamicScalingInSuspended": False,
                "DynamicScalingOutSuspended": True,
                "ScheduledScalingSuspended": False,
            },
        },
    }
    arns = {}
    for dim, spec in registered.items():
        out = aas.register_scalable_target(
            ServiceNamespace=NAMESPACE,
            ResourceId=resource_id,
            ScalableDimension=dim,
            Tags={"sim2real": CHECK},
            **spec,
        )
        ctx.on_cleanup(
            _teardown(
                lambda d=dim: aas.deregister_scalable_target(
                    ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=d
                ),
                "ObjectNotFoundException",
            )
        )
        arn = out.get("ScalableTargetARN", "")
        prefix = f"arn:aws:application-autoscaling:{ctx.region}:{ctx.account}:scalable-target/"
        assert arn.startswith(prefix) and len(arn) > len(prefix), (
            f"the {dim} registration returned an ARN "
            f"{'with an empty id' if arn.startswith(prefix) else 'of another account, Region or type'}"
        )
        arns[dim] = arn

    targets = _wait_for(
        ctx,
        lambda: _targets_of(aas, table),
        lambda got: set(got) == set(registered),
        "both registered dimensions",
    )
    for dim, spec in registered.items():
        got = targets[dim]
        sent = {
            "ServiceNamespace": NAMESPACE,
            "ResourceId": resource_id,
            "ScalableDimension": dim,
            "ScalableTargetARN": arns[dim],
            **spec,
        }
        read = {k: got.get(k) for k in sent}
        assert read == sent, f"the {dim} target reads back as {read!r}, registered as {sent!r}"

    # Whole seconds, weeks ahead: the action is stored without ever starting.
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    start = now + datetime.timedelta(days=20)
    end = now + datetime.timedelta(days=40)
    at_time = (now + datetime.timedelta(days=30)).replace(tzinfo=None)
    full_name = ctx.unique_name("sim2real-aas-rt-full-")
    lean_name = ctx.unique_name("sim2real-aas-rt-lean-")
    full = {
        "ScheduledActionName": full_name,
        "ServiceNamespace": NAMESPACE,
        "ResourceId": resource_id,
        "ScalableDimension": WRITE_DIM,
        "Schedule": "cron(25 4 ? * TUE *)",
        "Timezone": "America/Denver",
        "StartTime": start,
        "EndTime": end,
        "ScalableTargetAction": {"MinCapacity": 2, "MaxCapacity": 3},
    }
    lean = {
        "ScheduledActionName": lean_name,
        "ServiceNamespace": NAMESPACE,
        "ResourceId": resource_id,
        "ScalableDimension": READ_DIM,
        "Schedule": f"at({at_time.isoformat()})",
        "ScalableTargetAction": {"MaxCapacity": 2},
    }
    for action in (full, lean):
        aas.put_scheduled_action(**action)
        ctx.on_cleanup(
            _teardown(
                lambda a=action: aas.delete_scheduled_action(
                    ServiceNamespace=NAMESPACE,
                    ResourceId=resource_id,
                    ScalableDimension=a["ScalableDimension"],
                    ScheduledActionName=a["ScheduledActionName"],
                ),
                "ObjectNotFoundException",
            )
        )

    stored = _wait_for(
        ctx,
        lambda: _actions_of(aas, table, [full_name, lean_name]),
        lambda got: set(got) == {full_name, lean_name},
        "both scheduled actions",
    )
    got_full = stored[full_name]
    read_full = {k: got_full.get(k) for k in full}
    assert read_full == full, f"the full action reads back as {read_full!r}, sent as {full!r}"

    got_lean = stored[lean_name]
    read_lean = {k: got_lean.get(k) for k in lean}
    assert read_lean == lean, f"the lean action reads back as {read_lean!r}, sent as {lean!r}"
    unsent = {k: got_lean[k] for k in ("StartTime", "EndTime") if k in got_lean}
    assert unsent == {}, f"the lean action carries window members it was never given: {unsent!r}"

    for name, action in ((full_name, full), (lean_name, lean)):
        arn = stored[name].get("ScheduledActionARN", "")
        prefix = f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:scheduledAction:"
        suffix = f":resource/dynamodb/{resource_id}:scheduledActionName/{name}"
        assert arn.startswith(prefix) and arn.endswith(suffix), (
            f"the {action['ScalableDimension']} action's ARN has the shape "
            f"{'expected' if arn.startswith(prefix) else 'of another account or Region'} "
            f"prefix and {'the' if arn.endswith(suffix) else 'a different'} resource suffix"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

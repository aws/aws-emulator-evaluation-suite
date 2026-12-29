"""scheduled-action-arn-keeps-its-identity-across-upsert-and-sibling-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-arn-keeps-its-identity-across-upsert-and-sibling-delete"
GROUP = "identity"
SERVICES = ["application-autoscaling"]

_NS = "dynamodb"
_WRITE = "dynamodb:table:WriteCapacityUnits"
_READ = "dynamodb:table:ReadCapacityUnits"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


def _actions(aas, resource_id: str) -> dict:
    """Every scheduled action stored on ``resource_id``, keyed by (name, dimension)."""
    found = {}
    pages = aas.get_paginator("describe_scheduled_actions").paginate(
        ServiceNamespace=_NS, ResourceId=resource_id)
    for page in pages:
        for act in page["ScheduledActions"]:
            found[(act["ScheduledActionName"], act["ScalableDimension"])] = act
    return found


def _actions_settle(aas, resource_id: str, done, budget_s: float = 60.0) -> dict:
    """The stored actions, read until ``done(actions)`` holds or the budget ends (listing lags)."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _actions(aas, resource_id)
        if done(got) or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _arn_parts(arn: str) -> tuple[str, str, str, str]:
    """(prefix, action id, resource part, name part) of a scheduled action ARN."""
    m = re.fullmatch(r"(arn:aws:autoscaling:[^:]+:\d{12}:scheduledAction):([0-9a-f-]{36}):"
                     r"(resource/[^:]+):(scheduledActionName/.+)", arn)
    assert m, f"scheduled action ARN {arn!r} does not have the documented shape"
    return m.group(1), m.group(2), m.group(3), m.group(4)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A scheduled action's ARN names its target and its own name, keeps its identity when
    the action is re-put with a new schedule, and survives deleting a sibling on the target.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DescribeScheduledActions.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")
    table = ctx.unique_name("sim2real-sa-arn-")
    rid = f"table/{table}"

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for dim in (_WRITE, _READ):
        aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=dim,
                                     MinCapacity=1, MaxCapacity=4)
        ctx.on_cleanup(_teardown(
            lambda d=dim: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=d),
            "ObjectNotFoundException"))

    first = ctx.unique_name("sim2real-sa-first-")
    second = ctx.unique_name("sim2real-sa-second-")
    plan = [(first, _WRITE, "at(2099-03-01T08:00:00)", {"MinCapacity": 2, "MaxCapacity": 3}),
            (second, _WRITE, "at(2099-04-01T08:00:00)", {"MinCapacity": 1, "MaxCapacity": 2}),
            (first, _READ, "at(2099-05-01T08:00:00)", {"MinCapacity": 3, "MaxCapacity": 4})]
    for name, dim, schedule, action in plan:
        aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=dim,
                                 ScheduledActionName=name, Schedule=schedule,
                                 ScalableTargetAction=action)
        ctx.on_cleanup(_teardown(
            lambda n=name, d=dim: aas.delete_scheduled_action(
                ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=d, ScheduledActionName=n),
            "ObjectNotFoundException"))

    expected = sorted((n, d) for n, d, _, _ in plan)
    stored = _actions_settle(aas, rid, lambda got: sorted(got) == expected)
    assert sorted(stored) == expected, (
        f"stored actions are {sorted(stored)!r}, expected the three put")
    ids = {}
    for name, dim, schedule, action in plan:
        act = stored[(name, dim)]
        assert act["Schedule"] == schedule, f"{name} on {dim} reads schedule {act['Schedule']!r}"
        assert act["ScalableTargetAction"] == action, (
            f"{name} on {dim} reads target action {act['ScalableTargetAction']!r}, expected {action!r}")
        prefix, action_id, resource, named = _arn_parts(act["ScheduledActionARN"])
        assert prefix == f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:scheduledAction", (
            f"ARN of {name} on {dim} starts {prefix!r}")
        assert resource == f"resource/{_NS}/{rid}", f"ARN of {name} names resource {resource!r}"
        assert named == f"scheduledActionName/{name}", f"ARN of {name} ends {named!r}"
        ids[(name, dim)] = action_id
    # The id segment belongs to the scalable target: shared on one dimension, distinct across them.
    assert ids[(first, _WRITE)] == ids[(second, _WRITE)], (
        "two actions on the write-capacity target carry different id segments")
    assert ids[(first, _READ)] != ids[(first, _WRITE)], (
        "the read- and write-capacity targets share one id segment")
    first_arn = stored[(first, _WRITE)]["ScheduledActionARN"]
    second_arn = stored[(second, _WRITE)]["ScheduledActionARN"]

    moved = {"MinCapacity": 1, "MaxCapacity": 4}
    aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE,
                             ScheduledActionName=first, Schedule="cron(0 6 1 * ? 2099)",
                             ScalableTargetAction=moved)
    aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE,
                                ScheduledActionName=second)

    def _settled(got: dict) -> bool:
        mine = got.get((first, _WRITE), {})
        return (sorted(got) == sorted([(first, _WRITE), (first, _READ)])
                and mine.get("Schedule") == "cron(0 6 1 * ? 2099)")

    after = _actions_settle(aas, rid, _settled)
    assert sorted(after) == sorted([(first, _WRITE), (first, _READ)]), (
        f"after the upsert and the delete the stored actions are {sorted(after)!r}")
    kept = after[(first, _WRITE)]
    assert kept["ScheduledActionARN"] == first_arn, (
        "re-putting the action under its own name changed its ARN")
    assert (kept["Schedule"], kept["ScalableTargetAction"]) == ("cron(0 6 1 * ? 2099)", moved), (
        f"the upsert reads back {kept['Schedule']!r} and {kept['ScalableTargetAction']!r}")
    assert after[(first, _READ)]["ScheduledActionARN"] == stored[(first, _READ)]["ScheduledActionARN"], (
        "deleting a write-capacity action changed the read-capacity action's ARN")

    aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=rid, ScalableDimension=_WRITE,
                             ScheduledActionName=second, Schedule="at(2099-04-01T08:00:00)",
                             ScalableTargetAction={"MinCapacity": 1, "MaxCapacity": 2})
    again = _actions_settle(aas, rid, lambda got: (second, _WRITE) in got)
    assert (second, _WRITE) in again, "the action put again after its delete never lists"
    assert again[(second, _WRITE)]["ScheduledActionARN"] == second_arn, (
        "the action put again under its deleted name reads a different ARN than before")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

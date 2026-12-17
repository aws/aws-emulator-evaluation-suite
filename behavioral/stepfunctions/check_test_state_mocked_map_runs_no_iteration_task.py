"""test-state-mocked-map-runs-no-iteration-task."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-state-mocked-map-runs-no-iteration-task"
GROUP = "test-state"
SERVICES = ["stepfunctions"]

_SKUS = ["kettle", "toaster", "mixer"]


def _gone_or_raise(undo, *not_found):
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _make_role(ctx, activity_prefix_arn: str) -> str:
    """A role Step Functions may assume whose only grant is creating activities under one prefix."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tsmap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop_role():
        _gone_or_raise(lambda: iam.delete_role_policy(RoleName=name, PolicyName="mark"),
                       "NoSuchEntity")
        _gone_or_raise(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(_drop_role)
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:CreateActivity",
                       "Resource": activity_prefix_arn + "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="mark", PolicyDocument=json.dumps(grant))
    return arn


def _exists(sfn, arn: str) -> bool:
    try:
        sfn.describe_activity(activityArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ActivityDoesNotExist":
            return False
        raise
    return True


def _mark_task(prefix: str) -> dict:
    """An SDK task that creates the activity ``<prefix>-<sku>``: proof that it ran for that item."""
    return {
        "Type": "Task",
        "Resource": "arn:aws:states:::aws-sdk:sfn:createActivity",
        "Parameters": {"Name.$": f"States.Format('{prefix}-{{}}', $.sku)"},
        "End": True,
    }


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TestState on a mocked Map state answers from the mock and never runs its iterations: the
    iteration task, which creates an activity when tested alone, creates none for any item when
    the Map wrapping it is tested, while each item is still passed through the ItemSelector.
    """
    sfn = ctx.client("stepfunctions")
    prefix = ctx.unique_name("sim2real-tsmap-")
    arn_of = {sku: f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{prefix}-{sku}"
              for sku in ["control", *_SKUS]}
    role_arn = _make_role(ctx, f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{prefix}-")
    for arn in arn_of.values():
        ctx.on_cleanup(lambda a=arn: _gone_or_raise(lambda: sfn.delete_activity(activityArn=a),
                                                    "ActivityDoesNotExist"))

    # Positive control: the iteration's own task, tested alone with the same role, really creates
    # its activity. Until the role's grant propagates the task fails rather than raising.
    started = time.monotonic()
    for attempt in range(10):
        alone = sfn.test_state(definition=json.dumps(_mark_task(prefix)), roleArn=role_arn,
                               input=json.dumps({"sku": "control"}))
        if alone["status"] == "SUCCEEDED" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 10))
    assert alone["status"] == "SUCCEEDED", (
        f"the lone iteration task did not succeed: status={alone['status']!r}, "
        f"error={alone.get('error')!r}"
    )
    assert json.loads(alone["output"])["ActivityArn"] == arn_of["control"], (
        f"the lone task created {json.loads(alone['output']).get('ActivityArn')!r}, "
        f"expected the activity named {prefix}-control"
    )
    deadline = time.monotonic() + 60
    while not _exists(sfn, arn_of["control"]):
        if time.monotonic() > deadline:
            raise AssertionError("the control task's activity never became describable")
        time.sleep(1)
    latency = time.monotonic() - started

    mapped = {
        "Type": "Map",
        "ItemsPath": "$.orders",
        "ItemSelector": {"sku.$": "$$.Map.Item.Value.sku", "slot.$": "$$.Map.Item.Index"},
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "INLINE"},
            "StartAt": "Mark",
            "States": {"Mark": _mark_task(prefix)},
        },
        "ResultPath": "$.marks",
        "End": True,
    }
    orders = [{"sku": s} for s in _SKUS]
    mocked = [{"ActivityArn": "mocked", "slot": i} for i in range(len(_SKUS))]
    result = sfn.test_state(definition=json.dumps(mapped), roleArn=role_arn,
                            input=json.dumps({"orders": orders}), inspectionLevel="DEBUG",
                            mock={"result": json.dumps(mocked), "fieldValidationMode": "NONE"})
    assert result["status"] == "SUCCEEDED", (
        f"mocked Map status {result['status']!r}, error={result.get('error')!r}"
    )
    assert json.loads(result["output"]) == {"orders": orders, "marks": mocked}, (
        f"mocked Map output {result['output']!r} is not the input with the mock at $.marks"
    )
    selected = [json.loads(s) if isinstance(s, str) else s
                for s in json.loads(result["inspectionData"]["afterItemSelector"])]
    want = [{"sku": s, "slot": i} for i, s in enumerate(_SKUS)]
    assert selected == want, f"afterItemSelector was {selected!r}, expected {want!r}"

    # No iteration ran, so no item's activity exists. Absence is held for three times the
    # control's measured latency (at least 10 s) on the same wiring.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while True:
        made = [s for s in _SKUS if _exists(sfn, arn_of[s])]
        assert made == [], f"testing the mocked Map ran the iteration task for items {made!r}"
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)
    assert _exists(sfn, arn_of["control"]), "the control task's activity disappeared"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

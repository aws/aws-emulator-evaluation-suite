"""distributed-map-max-input-bytes-per-batch-over-256-kib-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'distributed-map-max-input-bytes-per-batch-over-256-kib-rejected'
GROUP = 'distributed-map'
SERVICES = ['stepfunctions']

_KIB_256 = 262144
_PARCELS = [{"parcel": "p1"}, {"parcel": "p2"}, {"parcel": "p3"}]


def _gone_ok(undo, *absent: str):
    """A cleanup for ``undo``; the listed codes mean the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an accepted call raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _definition(max_bytes: int) -> str:
    return json.dumps({
        "StartAt": "Pack",
        "States": {
            "Pack": {
                "Type": "Map",
                "ItemsPath": "$.parcels",
                "ItemBatcher": {"MaxInputBytesPerBatch": max_bytes},
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    "StartAt": "Keep",
                    "States": {"Keep": {"Type": "Pass", "End": True}},
                },
                "End": True,
            },
        },
    })


def _trusted_role(ctx, iam, machine_name: str) -> str:
    name = ctx.unique_name("sim2real-sfn-bytecap-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution",
             "Resource": f"{prefix}:stateMachine:{machine_name}"},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{prefix}:execution:{machine_name}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="map-children"),
        "NoSuchEntity",
    ))
    return arn


def _remove_machine(sfn, arn: str, budget_s: float = 300.0) -> None:
    """Delete the machine, then wait until it no longer reads back, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _create(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried only on the AccessDeniedException a new role answers with."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 10.0))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, exec_arn: str) -> dict:
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        described = sfn.describe_execution(executionArn=exec_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(2)


def _wind_down(sfn, exec_arn: str) -> None:
    """Stop a run still going and wait for it to end, before its machine is deleted."""
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)
    deadline = time.monotonic() + 60
    while sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 60s after StopExecution")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreateStateMachine refuses a Distributed Map whose MaxInputBytesPerBatch is 262145 with
    InvalidDefinition and creates nothing; at 262144 the machine is created and batches its items.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itembatcher.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    over_name = ctx.unique_name("sim2real-sfn-bytecap-over-")
    at_name = ctx.unique_name("sim2real-sfn-bytecap-at-")
    role_arn = _trusted_role(ctx, iam, at_name)
    over_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{over_name}"

    # Registered before the refused create, so a target that accepts it still cleans up.
    ctx.on_cleanup(_gone_ok(lambda a=over_arn: _remove_machine(sfn, a), "StateMachineDoesNotExist"))
    code, message = _refusal(lambda: _create(ctx, sfn, over_name, _definition(_KIB_256 + 1),
                                              role_arn))
    expected = (
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Maximum value is "
        f"{_KIB_256} at /States/Pack/ItemBatcher/MaxInputBytesPerBatch'"
    )
    assert (code, message) == ("InvalidDefinition", expected), (
        f"MaxInputBytesPerBatch={_KIB_256 + 1} was refused with {(code, message)!r}, "
        f"expected {('InvalidDefinition', expected)!r}"
    )
    code, message = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=over_arn))
    assert (code, message) == (
        "StateMachineDoesNotExist", f"State Machine Does Not Exist: '{over_arn}'"
    ), f"the refused machine reads back as {(code, message)!r} instead of absent"

    at_arn = _create(ctx, sfn, at_name, _definition(_KIB_256), role_arn)
    ctx.on_cleanup(_gone_ok(lambda a=at_arn: _remove_machine(sfn, a), "StateMachineDoesNotExist"))
    arn_head = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    assert re.fullmatch(rf"{arn_head}:stateMachine:{re.escape(at_name)}", at_arn), (
        f"CreateStateMachine returned stateMachineArn {at_arn!r}"
    )
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=at_arn)["definition"])
    batcher = stored["States"]["Pack"]["ItemBatcher"]
    assert batcher == {"MaxInputBytesPerBatch": _KIB_256}, (
        f"the machine created at the limit stores ItemBatcher {batcher!r}"
    )

    pause = 2.0
    for attempt in range(10):
        exec_arn = sfn.start_execution(
            stateMachineArn=at_arn, input=json.dumps({"parcels": _PARCELS})
        )["executionArn"]
        ctx.on_cleanup(_gone_ok(lambda a=exec_arn: _wind_down(sfn, a), "ExecutionDoesNotExist"))
        assert re.fullmatch(rf"{arn_head}:execution:{re.escape(at_name)}:[^:]+", exec_arn), (
            f"StartExecution returned executionArn {exec_arn!r}"
        )
        final = _finish(ctx, sfn, exec_arn)
        # A role created moments ago, or its inline policy, may not have reached Step Functions.
        cause = final.get("cause") or ""
        if final["status"] != "FAILED" or attempt == 9 or not any(
            m in cause for m in ("failed to assume the provided role",
                                 "is not authorized to perform: states:StartExecution")
        ):
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert final["status"] == "SUCCEEDED", (
        f"the run at MaxInputBytesPerBatch={_KIB_256} ended {final['status']!r}: "
        f"{final.get('error')!r} {final.get('cause')!r}"
    )
    batches = json.loads(final["output"])
    assert batches == [{"Items": _PARCELS}], (
        f"three small parcels under a {_KIB_256}-byte bound were batched as {batches!r}, "
        "expected one batch holding all three"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

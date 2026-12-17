"""jsonata-type-of-path-results-unwraps-one-element-sequences."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-type-of-path-results-unwraps-one-element-sequences"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "states.amazonaws.com"}}],
})

# output field -> (JSONata expression over the execution input, the $type result it yields)
_PROBES = {
    "single": ("$type($states.input.solo.price)", "number"),
    "singleKept": ("$type($states.input.solo.price[])", "array"),
    "pair": ("$type($states.input.duo.price)", "array"),
    "pairFirst": ("$type($states.input.duo[0].price)", "number"),
    "singleRow": ("$type($states.input.solo[0])", "object"),
    # Only a sequence unwraps: a value that is itself a one-element array stays an array.
    "boxedValue": ("$type($states.input.boxed.price)", "array"),
    "chained": ("$states.input.solo.label ~> $type()", "string"),
    "none": ("$type($states.input.empty.price)", "undefined"),
}

_INPUT = {
    "solo": [{"price": 0, "label": "été \U0001f31e"}],
    "duo": [{"price": 4}, {"price": "4"}],
    "boxed": [{"price": [7]}],
    "empty": [],
}


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so that only the resource's own absence codes are swallowed."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return call


def _seconds(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 20.0))


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it no longer describes, or describes DELETING with no
    execution left running, so the role it was created with is never removed under it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not live:
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"machine still {status!r} with {len(live)} running execution(s)")
        time.sleep(2)


def _jsonata_machine(ctx, output: dict) -> str:
    """A STANDARD JSONata machine whose single Pass state emits ``output``."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-jtype-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": "Classify",
        "States": {"Classify": {"Type": "Pass", "Output": output, "End": True}},
    })
    machine = ctx.unique_name("sim2real-jtype-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=machine, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role until IAM lets it be assumed; nothing reports that.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone_ok(lambda a=arn: _remove_machine(ctx, sfn, a),
                            "StateMachineDoesNotExist"))
    return arn


def _ended(ctx, sfn, machine_arn: str, payload) -> dict:
    """StartExecution with ``payload``; DescribeExecution once it is no longer RUNNING."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload)
    )["executionArn"]
    stop_at = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still RUNNING at its deadline: {seen!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$type of a path that yields one value names that value's own type unless [] keeps the array,
    names "array" for two values or an array value, and "undefined" for an empty sequence.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    output = {key: "{% " + expr + " %}" for key, (expr, _) in _PROBES.items()}
    arn = _jsonata_machine(ctx, output)

    done = _ended(ctx, sfn, arn, _INPUT)
    assert done["status"] == "SUCCEEDED", (
        f"execution ended {done['status']!r}: error={done.get('error')!r} "
        f"cause={done.get('cause')!r}"
    )
    got = json.loads(done["output"])
    want = {key: expected for key, (_, expected) in _PROBES.items()}
    wrong = {k: (got.get(k), v) for k, v in want.items() if got.get(k) != v}
    assert not wrong, f"$type results differ (got, expected): {wrong!r}"
    assert set(got) == set(want), f"output keys {sorted(got)!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

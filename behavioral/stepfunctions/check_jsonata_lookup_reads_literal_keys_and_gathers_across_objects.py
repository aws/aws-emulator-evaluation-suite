"""jsonata-lookup-reads-literal-keys-and-gathers-across-objects."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-lookup-reads-literal-keys-and-gathers-across-objects"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _wait_budget(ctx, cap_s: float) -> float:
    """A wait bounded by the runner's remaining time, never below a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 30.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx) -> str:
    """A role Step Functions may assume; a machine of Pass states needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnlookup-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and confirm it left ACTIVE before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # With every execution finished, DELETING runs no workflow that still assumes the role.
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError(f"state machine still {status!r} after its delete")


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfnlookup-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution until it finishes."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $lookup reads a key literally (a dotted key is not a path), gathers the key across
    an array of objects, collapses a single hit to its value, and yields nothing for a missing key.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    output = {
        "colour": "{% $lookup($states.input.record, 'colour') %}",
        "dotted": "{% $lookup($states.input.record, 'size.cm') %}",
        "nested": "{% $lookup($states.input.record, $states.input.key) %}",
        "gathered": "{% $lookup($states.input.rows, 'sku') %}",
        "single": "{% $lookup($states.input.rows, 'qty') %}",
        "missing": "{% $exists($lookup($states.input.record, 'weight')) %}",
    }
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Read",
        "States": {"Read": {"Type": "Pass", "Output": output, "End": True}},
    }
    machine = _make_machine(ctx, sfn, role_arn, definition)
    payload = {
        "record": {"colour": "teal", "size.cm": 12, "size": {"cm": 99}, "tags": ["a", "b"]},
        "key": "size",
        "rows": [{"sku": "k-1", "qty": 4}, {"note": "none"}, {"sku": "k-2"}],
    }
    done = _execute(ctx, sfn, machine, payload)
    assert done["status"] == "SUCCEEDED", (
        f"the lookups must succeed, got {done['status']!r} cause={done.get('cause')!r}"
    )
    got = json.loads(done["output"])
    assert got["colour"] == payload["record"]["colour"], f"plain key gave {got['colour']!r}"
    assert got["dotted"] == 12, (
        f"'size.cm' must name the literal key, not the path size.cm (99), got {got['dotted']!r}"
    )
    assert got["nested"] == {"cm": 99}, f"a key read from input gave {got['nested']!r}"
    assert got["gathered"] == ["k-1", "k-2"], (
        f"$lookup over an array must gather every sku in order, got {got['gathered']!r}"
    )
    assert got["single"] == 4, f"one hit across the array must collapse to 4, got {got['single']!r}"
    assert got["missing"] is False, f"a missing key must yield nothing, got {got['missing']!r}"
    assert set(got) == set(output), f"output keys were {sorted(got)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

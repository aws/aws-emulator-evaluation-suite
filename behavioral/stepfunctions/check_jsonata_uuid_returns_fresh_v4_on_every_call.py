"""jsonata-uuid-returns-fresh-v4-on-every-call."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-uuid-returns-fresh-v4-on-every-call"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_V4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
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
    name = ctx.unique_name("sim2real-sfnuuid-")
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
    name = ctx.unique_name("sim2real-sfnuuid-sm-")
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


def _assigned(sfn, exec_arn: str, state: str) -> dict:
    """The variables a state assigned, as its PassStateExited event records them."""
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    for page in pages:
        for event in page["events"]:
            details = event.get("stateExitedEventDetails") or {}
            if details.get("name") == state:
                return details.get("assignedVariables") or {}
    raise AssertionError(f"no exit event for state {state!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $uuid() returns a lowercase 36-character v4 UUID that is fresh on every call, in one
    expression, across states and across executions, and an assigned UUID keeps its value.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Mint",
        "States": {
            "Mint": {"Type": "Pass", "Assign": {"minted": "{% $uuid() %}"}, "Next": "Report"},
            "Report": {
                "Type": "Pass",
                "Output": {
                    "minted": "{% $minted %}",
                    "later": "{% $uuid() %}",
                    "pair": "{% [$uuid(), $uuid()] %}",
                    "typeName": "{% $type($uuid()) %}",
                },
                "End": True,
            },
        },
    }
    machine = _make_machine(ctx, sfn, role_arn, definition)

    seen = []
    for _ in range(2):
        done = _execute(ctx, sfn, machine, {})
        assert done["status"] == "SUCCEEDED", (
            f"the execution must succeed, got {done['status']!r} cause={done.get('cause')!r}"
        )
        got = json.loads(done["output"])
        assert got["typeName"] == "string", f"$type($uuid()) was {got['typeName']!r}"
        values = [got["minted"], got["later"], *got["pair"]]
        bad = [v for v in values if not (isinstance(v, str) and _V4.fullmatch(v))]
        assert not bad, f"$uuid() must return lowercase v4 UUIDs, got {bad!r}"
        recorded = _assigned(sfn, done["executionArn"], "Mint")
        assert recorded == {"minted": json.dumps(got["minted"])}, (
            f"the history must record the UUID Mint assigned, got {recorded!r} "
            f"against output {got['minted']!r}"
        )
        seen.extend(values)
    assert len(set(seen)) == len(seen) == 8, (
        f"eight $uuid() calls over two executions must give eight values, got {len(set(seen))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""express-sync-execution-name-reuse-runs-again-while-standard-refuses-it."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "express-sync-execution-name-reuse-runs-again-while-standard-refuses-it"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """EXPRESS executions are not idempotent on name: two StartSyncExecution calls with one name and
    different inputs both run, each under its own execution ARN and output, while a STANDARD machine
    with the same definition refuses the reused name with ExecutionAlreadyExists.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/choosing-workflow-type.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    standard = _create(ctx, name=ctx.unique_name("sim2real-scn-sfn-"), role_arn=role_arn,
                       definition=_ASL)["stateMachineArn"]
    express = _create(ctx, name=ctx.unique_name("sim2real-scn-sfnx-"), role_arn=role_arn,
                      definition=_ASL, sm_type="EXPRESS")["stateMachineArn"]
    name = ctx.unique_name("reused-")

    first = sfn.start_sync_execution(stateMachineArn=express, name=name,
                                     input=json.dumps({"taskId": "first"}))
    second = sfn.start_sync_execution(stateMachineArn=express, name=name,
                                      input=json.dumps({"taskId": "second"}))
    assert (first["status"], second["status"]) == ("SUCCEEDED", "SUCCEEDED"), (
        f"both EXPRESS runs under one name must succeed, got "
        f"{(first['status'], second['status'])!r}"
    )
    assert first["executionArn"] != second["executionArn"], (
        f"a reused EXPRESS name must mint a new execution, both returned {first['executionArn']!r}"
    )
    prefix = express.replace(":stateMachine:", ":express:", 1) + f":{name}:"
    for run_ in (first, second):
        assert run_["executionArn"].startswith(prefix), (
            f"an EXPRESS execution ARN is <machine as express>:<name>:<id>; expected the prefix "
            f"{prefix!r}, got {run_['executionArn']!r}"
        )
    assert json.loads(first["output"])["detail"]["taskId"] == "first", (
        f"the first run must process its own input, output {first['output']!r}"
    )
    assert json.loads(second["output"])["detail"]["taskId"] == "second", (
        f"the second run must process its own input, not replay the first, output "
        f"{second['output']!r}"
    )

    # Control: STANDARD executions are unique by name, so the same reuse is refused there.
    started = sfn.start_execution(stateMachineArn=standard, name=name,
                                  input=json.dumps({"taskId": "first"}))["executionArn"]
    assert _terminal(ctx, started)["status"] == "SUCCEEDED", (
        f"the STANDARD control execution {started!r} did not succeed"
    )
    got = _error(lambda: sfn.start_execution(stateMachineArn=standard, name=name,
                                             input=json.dumps({"taskId": "second"})))
    assert got == ("ExecutionAlreadyExists", f"Execution Already Exists: '{started}'"), (
        f"reusing a STANDARD execution name with different input was answered {got!r}"
    )
    listed = [e["executionArn"] for page in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=standard) for e in page["executions"]]
    assert listed == [started], (
        f"the refused STANDARD start must add no execution, ListExecutions shows {listed!r}"
    )


_ASL = json.dumps(
    {
        "Comment": "reconciliation task orchestration",
        "StartAt": "Normalize",
        "States": {
            "Normalize": {
                "Type": "Pass",
                "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
                "ResultPath": "$.detail",
                "Next": "TaskSucceeded",
            },
            "TaskSucceeded": {"Type": "Succeed"},
        },
    }
)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED where real AWS rejects it")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _terminal(ctx, execution_arn: str, *, timeout_s: float = 120.0) -> dict:
    """Poll DescribeExecution to any terminal status. Never asserts how long it took."""
    sfn = ctx.client("stepfunctions")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = sfn.describe_execution(executionArn=execution_arn)
        if last["status"] != "RUNNING":
            return last
        time.sleep(2)
    raise AssertionError(
        f"{execution_arn} was still RUNNING after {timeout_s}s. Last describe: {last!r}"
    )

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_ROLE_PROPAGATION_WAIT_S = 90.0


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD") -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs (no pollable condition)."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    kwargs = {"name": name, "definition": definition, "roleArn": role_arn,
              "tags": [{"key": "sim2real:managed", "value": "true"}]}
    if sm_type != "STANDARD":
        kwargs["type"] = sm_type
    deadline = time.monotonic() + _ROLE_PROPAGATION_WAIT_S
    last = None
    while True:
        try:
            resp = sfn.create_state_machine(**kwargs)
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateStateMachine still AccessDenied after {_ROLE_PROPAGATION_WAIT_S}s of "
                    f"role propagation: {last}"
                ) from exc
            time.sleep(3)
    arn = resp["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

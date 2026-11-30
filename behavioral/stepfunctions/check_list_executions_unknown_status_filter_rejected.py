"""list-executions-unknown-status-filter-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-unknown-status-filter-rejected"
GROUP = "status-filter-validation"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_MACHINE = json.dumps({
    "StartAt": "Stamp",
    "States": {
        "Stamp": {"Type": "Pass", "Result": "stamped", "ResultPath": "$.mark", "Next": "Done"},
        "Done": {"Type": "Succeed"},
    },
})


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so it returns only on the resource's own not-found codes and raises otherwise."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; raises itself if ``fn`` succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


def _delete_machine(sfn, arn: str) -> None:
    """Request deletion and wait until DescribeStateMachine shows it DELETING or gone."""
    sfn.delete_state_machine(stateMachineArn=arn)
    status = None
    for attempt in range(10):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(min(2 ** attempt, 5))
    raise AssertionError(f"after DeleteStateMachine the status stayed {status!r}")


def _make_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while a just-created role cannot yet be assumed by the service."""
    attempt = 0
    while True:
        try:
            out = sfn.create_state_machine(
                name=name, definition=_MACHINE, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return out["stateMachineArn"]
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt >= 10:
                raise
            time.sleep(min(2 ** attempt, 10))


def _listed(sfn, sm_arn: str, status: str) -> set[str]:
    pages = sfn.get_paginator("list_executions").paginate(
        stateMachineArn=sm_arn, statusFilter=status
    )
    return {e["executionArn"] for page in pages for e in page["executions"]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """ListExecutions refuses a statusFilter outside its enum (COMPLETED) with a ValidationException
    naming the allowed values, while the documented SUCCEEDED filter lists the finished run.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-sfn-lsf-")
    sm_name = ctx.unique_name("sim2real-sfn-lsf-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    sm_arn = _make_machine(sfn, sm_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, sm_arn), "StateMachineDoesNotExist"))

    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name="filter-subject", input=json.dumps({"id": 41})
    )["executionArn"]
    status = "RUNNING"
    for attempt in range(30):
        desc = sfn.describe_execution(executionArn=exec_arn)
        status = desc["status"]
        if status != "RUNNING":
            break
        time.sleep(min(1 + attempt, 5))
    assert status == "SUCCEEDED", f"the run ended {status!r}, expected 'SUCCEEDED'"
    assert json.loads(desc["output"]) == {"id": 41, "mark": "stamped"}, (
        f"the run's output was {desc['output']!r}, expected the input plus mark='stamped'"
    )

    # The status index may trail DescribeExecution; poll until the finished run is listed.
    succeeded: set[str] = set()
    for attempt in range(10):
        succeeded = _listed(sfn, sm_arn, "SUCCEEDED")
        if exec_arn in succeeded:
            break
        time.sleep(min(2 ** attempt, 5))
    assert succeeded == {exec_arn}, (
        f"statusFilter=SUCCEEDED listed {len(succeeded)} run(s), expected exactly the finished one"
    )

    code, message = _refused(
        lambda: sfn.list_executions(stateMachineArn=sm_arn, statusFilter="COMPLETED")
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value 'COMPLETED' at 'statusFilter' failed to satisfy "
        "constraint: Member must satisfy enum value set: "
        "[SUCCEEDED, TIMED_OUT, PENDING_REDRIVE, ABORTED, FAILED, RUNNING]",
    )
    assert (code, message) == want, (
        f"statusFilter=COMPLETED was refused with {(code, message)!r}, expected {want!r}"
    )

    assert _listed(sfn, sm_arn, "SUCCEEDED") == {exec_arn}, (
        "after the refused listing, statusFilter=SUCCEEDED no longer lists exactly the finished run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""start-execution-same-name-rejected-only-when-input-differs."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "start-execution-same-name-rejected-only-when-input-differs"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartExecution with a name already used is idempotent for the identical input while the
    execution is open, and rejected with ExecutionAlreadyExists once only the input differs; name,
    ARN and state machine are held identical throughout.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    arn = _create(ctx, name=ctx.unique_name("sim2real-scn-sfn-"), role_arn=role_arn,
                  definition=_ASL)["stateMachineArn"]

    exec_name = ctx.unique_name("tenant-")
    payload = json.dumps({"taskId": "ok", "tenant": exec_name})

    first = sfn.start_execution(stateMachineArn=arn, name=exec_name, input=payload)
    exec_arn = first["executionArn"]

    running = sfn.describe_execution(executionArn=exec_arn)
    assert running["status"] == "RUNNING", (
        f"both controls below need the execution still open; it is already {running['status']!r}"
    )

    # positive control: the byte-identical re-request resolves to the SAME execution
    again = sfn.start_execution(stateMachineArn=arn, name=exec_name, input=payload)
    assert again["executionArn"] == exec_arn, (
        f"the identical re-start returned {again['executionArn']!r}, not the original {exec_arn!r} — "
        f"a deterministic name is only an idempotency key if it resolves to one execution"
    )
    assert again["startDate"] == first["startDate"], (
        f"the identical re-start reported startDate {again['startDate']!r} against the original's "
        f"{first['startDate']!r} — it must be recognised, not restarted"
    )

    # the claim: change ONLY the input and the same name is now a conflict
    code, message = _error(
        lambda: sfn.start_execution(
            stateMachineArn=arn, name=exec_name, input=json.dumps({"taskId": "ok", "tenant": "other"})
        )
    )
    expected_message = f"Execution Already Exists: '{exec_arn}'"
    assert (code, message) == ("ExecutionAlreadyExists", expected_message), (
        f"restarting {exec_name!r} with a DIFFERENT input returned {(code, message)!r}, expected "
        f"('ExecutionAlreadyExists', {expected_message!r})"
    )

    # the effect is absent: no second execution exists under that name
    matching = [e for e in _list_executions(ctx, arn) if e["name"] == exec_name]
    assert len(matching) == 1, (
        f"{exec_name!r} appears {len(matching)} times in ListExecutions: "
        f"{[e['executionArn'] for e in matching]!r} — the refused start must not have run anything"
    )
    described = sfn.describe_execution(executionArn=exec_arn)
    assert json.loads(described["input"]) == json.loads(payload), (
        f"the refused start overwrote the execution's input with {described['input']!r}"
    )
    assert _terminal(ctx, exec_arn)["status"] == "SUCCEEDED", (
        "the original execution did not reach SUCCEEDED, so the conflict above was asserted against "
        "an execution that never ran"
    )


_ASL = json.dumps(
    {
        "Comment": "tenant provisioning",
        "StartAt": "Hold",
        "States": {
            "Hold": {"Type": "Wait", "Seconds": 5, "Next": "Normalize"},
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


def _teardown(undo, *not_found: str):
    """``undo()``, where a failed delete raises; only ``not_found`` codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS, which is a stronger signal than
    a code mismatch and must not read like one."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message") or ""
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _list_executions(ctx, arn: str) -> list[dict]:
    """PAGINATED."""
    out: list[dict] = []
    for page in ctx.client("stepfunctions").get_paginator("list_executions").paginate(
        stateMachineArn=arn
    ):
        out.extend(page["executions"])
    return out


def _terminal(ctx, execution_arn: str, *, timeout_s: float = 120.0) -> dict:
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
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn)))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""choice-state-routes-input-to-succeed-or-fail."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "choice-state-routes-input-to-succeed-or-fail"
GROUP = "execution"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One state machine, two inputs, two different terminal outcomes — and the output of the
    succeeding one carries the value the Pass state derived: `Parameters` copied a field via a
    `.$` path, and `ResultPath` merged it under `$.detail` instead of replacing the input.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    arn = _create(ctx, name=ctx.unique_name("sim2real-scn-sfn-"), role_arn=role_arn,
                  definition=_ASL)["stateMachineArn"]

    good = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("ok-"), input=json.dumps({"taskId": "ok"})
    )["executionArn"]
    bad = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("no-"), input=json.dumps({"taskId": "reject-me"})
    )["executionArn"]

    ok = _terminal(ctx, good)
    no = _terminal(ctx, bad)

    assert ok["status"] == "SUCCEEDED", (
        f"the matching input reached {ok['status']!r}, expected SUCCEEDED (error={ok.get('error')!r}, "
        f"cause={ok.get('cause')!r})"
    )
    assert no["status"] == "FAILED", (
        f"the non-matching input reached {no['status']!r}, expected FAILED — the Choice Default must "
        f"route to the Fail state"
    )

    # the succeeding execution's output is DERIVED, not echoed
    out = json.loads(ok["output"])
    assert out["taskId"] == "ok", (
        f"the output lost the original input: {out!r} — ResultPath must MERGE under $.detail, not "
        f"replace the input document"
    )
    assert out["detail"] == {"taskId": "ok", "status": "NORMALIZED"}, (
        f"the Pass state produced {out.get('detail')!r}; Parameters must copy taskId from the input "
        f"and add the literal status NORMALIZED"
    )

    # the failing execution carries the definition's error identity and no output
    assert no["error"] == "TaskProcessingFailed", (
        f"the failed execution reports error {no.get('error')!r}, but the Fail state declares "
        f"'TaskProcessingFailed'"
    )
    assert no["cause"] == "task processing did not complete successfully", (
        f"the failed execution reports cause {no.get('cause')!r}, which is not the Fail state's Cause"
    )
    assert "output" not in no, (
        f"a FAILED execution carries output {no.get('output')!r}; there is no successful result to "
        f"report and an emulator that supplies one makes failure indistinguishable from success"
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
                "Next": "CheckResult",
            },
            "CheckResult": {
                "Type": "Choice",
                "Choices": [
                    {"Variable": "$.taskId", "StringEquals": "ok", "Next": "TaskSucceeded"}
                ],
                "Default": "TaskFailed",
            },
            "TaskSucceeded": {"Type": "Succeed"},
            "TaskFailed": {
                "Type": "Fail",
                "Error": "TaskProcessingFailed",
                "Cause": "task processing did not complete successfully",
            },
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
    """A cleanup running ``undo()`` where a failed delete raises; only the resource's own
    not-found codes mean it is already gone."""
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
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

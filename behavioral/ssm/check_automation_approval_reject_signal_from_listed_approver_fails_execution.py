"""automation-approval-reject-signal-from-listed-approver-fails-execution."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-approval-reject-signal-from-listed-approver-fails-execution"
GROUP = "automation-approval"
SERVICES = ["ssm"]

_REASON = "change window closed"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _left_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _status_after(ssm, execution_id: str, passing: set[str], budget_s: float) -> dict:
    """The execution once its status leaves ``passing``."""
    deadline = time.monotonic() + budget_s
    while True:
        execution = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]
        if execution["AutomationExecutionStatus"] not in passing:
            return execution
        assert time.monotonic() < deadline, (
            f"execution still {execution['AutomationExecutionStatus']!r} after {budget_s:.0f}s"
        )
        time.sleep(2)


def _approver_session(ctx, sts, role_arn: str):
    """An SSM client signed as the approver role, retried while the new role propagates."""
    for attempt in range(8):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="approver")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    return ctx.client(
        "ssm",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _start_waiting(ctx, ssm, runbook: str) -> tuple[str, dict]:
    """Start the runbook and return the execution once it waits at its approval gate.

    A new role can read as an unknown approver for a while after STS accepts it, failing the
    execution at input validation; only that outcome starts a fresh execution.
    """
    for attempt in range(5):
        execution_id = ssm.start_automation_execution(DocumentName=runbook)[
            "AutomationExecutionId"
        ]
        ctx.on_cleanup(lambda eid=execution_id: _cancel(ssm, eid))
        assert len(execution_id) == 36 and str(uuid.UUID(execution_id)) == execution_id, (
            f"StartAutomationExecution returned an id of {len(execution_id)} chars, not a "
            "lowercase hyphenated UUID"
        )
        waiting = _status_after(ssm, execution_id, {"Pending", "InProgress"}, _left_s(ctx, 90.0))
        unknown_approver = waiting["AutomationExecutionStatus"] == "Failed" and (
            "is not a valid IAM principal" in (waiting.get("FailureMessage") or "")
        )
        if not unknown_approver or attempt == 4:
            break
        time.sleep(2 ** (attempt + 2))
    assert waiting["AutomationExecutionStatus"] == "Waiting", (
        f"the execution reached {waiting['AutomationExecutionStatus']!r} instead of waiting for "
        f"approval: {waiting.get('FailureMessage')!r}"
    )
    return execution_id, waiting


def _steps(ssm, execution_id: str) -> dict:
    return {
        s["StepName"]: s
        for s in ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)[
            "StepExecutions"
        ]
    }


def _cancel(ssm, execution_id: str) -> None:
    status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"
    ]["AutomationExecutionStatus"]
    if status in {"Pending", "InProgress", "Waiting"}:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")


@tags("axis:rejection", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A listed approver rejecting an aws:approve step fails the step with ApprovalStatus Rejected,
    ends the execution Failed without running the next step, and refuses later signals.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-approve.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role_name = ctx.unique_name("sim2real-approver-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="signal",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ssm:SendAutomationSignal", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="signal"), "NoSuchEntity"
        )
    )
    approver = _approver_session(ctx, sts, role_arn)

    runbook = ctx.unique_name("sim2real-approval-runbook-")
    content = {
        "schemaVersion": "0.3",
        "description": "One approval gate, then a one-second pause.",
        "mainSteps": [
            {
                "name": "gate",
                "action": "aws:approve",
                "timeoutSeconds": 600,
                "onFailure": "Abort",
                "inputs": {"Approvers": [role_arn], "MinRequiredApprovals": 1,
                           "Message": "approve the pause"},
            },
            {"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    }
    ssm.create_document(
        Name=runbook,
        DocumentType="Automation",
        DocumentFormat="JSON",
        Content=json.dumps(content),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    execution_id, _ = _start_waiting(ctx, ssm, runbook)
    held = _steps(ssm, execution_id)
    assert (held["gate"]["StepStatus"], held["pause"]["StepStatus"]) == ("Waiting", "Pending"), (
        "before any signal the gate and pause steps are "
        f"{(held['gate']['StepStatus'], held['pause']['StepStatus'])!r}, expected the gate "
        "waiting for approval and the pause not started"
    )

    approver.send_automation_signal(
        AutomationExecutionId=execution_id, SignalType="Reject", Payload={"Comment": [_REASON]}
    )

    ended = _status_after(
        ssm, execution_id, {"Pending", "InProgress", "Waiting"}, _left_s(ctx, 90.0)
    )
    assert ended["AutomationExecutionStatus"] == "Failed", (
        f"a rejected approval left the execution {ended['AutomationExecutionStatus']!r}, "
        "expected Failed"
    )

    steps = _steps(ssm, execution_id)
    assert set(steps) == {"gate", "pause"}, f"step executions listed: {sorted(steps)!r}"
    gate = steps["gate"]
    assert gate["StepStatus"] == "Failed", f"the rejected gate step is {gate['StepStatus']!r}"
    assert gate.get("Outputs", {}).get("ApprovalStatus") == ["Rejected"], (
        f"the gate step's ApprovalStatus output is {gate.get('Outputs', {}).get('ApprovalStatus')!r}"
    )
    decisions = [json.loads(d) for d in gate["Outputs"].get("ApproverDecisions", [])]
    assert [(d.get("Approver"), d.get("Decision"), d.get("Comment")) for d in decisions] == [
        (role_arn, "Reject", _REASON)
    ], f"the recorded approver decisions are {decisions!r}"
    assert steps["pause"]["StepStatus"] == "Pending", (
        f"the step after the rejected gate is {steps['pause']['StepStatus']!r}; it must never run"
    )

    code, message = _refusal(
        lambda: approver.send_automation_signal(
            AutomationExecutionId=execution_id, SignalType="Approve"
        )
    )
    assert code == "InvalidAutomationSignalException", (
        f"approving after the rejection was refused as {code!r}"
    )
    head = "Failed to process signal Approve, automation "
    tail = (
        " is in Failed status. Approve signal can only be sent to automations in Waiting status."
    )
    assert (
        message.startswith(head)
        and message.endswith(tail)
        and message[len(head) : len(message) - len(tail)] == execution_id
    ), f"the late Approve was refused with {message.replace(execution_id, '<execution-id>')!r}"

    # The same approver approving a second execution of the runbook lets it run to the end.
    approved_id, _ = _start_waiting(ctx, ssm, runbook)
    approver.send_automation_signal(AutomationExecutionId=approved_id, SignalType="Approve")
    done = _status_after(
        ssm, approved_id, {"Pending", "InProgress", "Waiting"}, _left_s(ctx, 90.0)
    )
    assert done["AutomationExecutionStatus"] == "Success", (
        f"an approved execution ended {done['AutomationExecutionStatus']!r}, expected Success: "
        f"{done.get('FailureMessage')!r}"
    )
    passed = _steps(ssm, approved_id)
    assert (passed["gate"]["StepStatus"], passed["pause"]["StepStatus"]) == ("Success", "Success"), (
        "after approval the gate and pause steps are "
        f"{(passed['gate']['StepStatus'], passed['pause']['StepStatus'])!r}"
    )
    assert passed["gate"].get("Outputs", {}).get("ApprovalStatus") == ["Approved"], (
        "the approved gate's ApprovalStatus output is "
        f"{passed['gate'].get('Outputs', {}).get('ApprovalStatus')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

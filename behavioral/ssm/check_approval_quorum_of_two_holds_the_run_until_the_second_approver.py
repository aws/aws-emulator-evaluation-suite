"""approval-quorum-of-two-holds-the-run-until-the-second-approver."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-quorum-of-two-holds-the-run-until-the-second-approver"
GROUP = "automation-approval"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
         "CompletedWithFailure", "Rejected", "Exited"}
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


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


def _wait_for(ctx, read, ok, what: str, cap_s: float = 240.0):
    """Re-read every 2 s until ``ok(value)``; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 60.0))
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _decider_role(ctx, iam, name: str) -> str:
    """Create a role in this account allowed only to signal automations; return its ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "ssm:SendAutomationSignal", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="decide", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="decide"), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}",
                        role["Arn"]), f"CreateRole returned an ARN of an unexpected form ({len(role['Arn'])} chars)"
    return role["Arn"]


def _as_role(ctx, role_arn: str):
    """An SSM client signing as ``role_arn``; bounded retry while the new trust propagates."""
    sts = ctx.client("sts")
    pause = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="decider")["Credentials"]
            return ctx.client("ssm", creds={"aws_access_key_id": c["AccessKeyId"],
                                            "aws_secret_access_key": c["SecretAccessKey"],
                                            "aws_session_token": c["SessionToken"]})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    raise AssertionError("the decider role never became assumable")


def _decide(decider, execution_id: str, kind: str) -> None:
    """Send ``kind`` as the decider; bounded retry while its inline policy propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            decider.send_automation_signal(AutomationExecutionId=execution_id, SignalType=kind)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)


def _gated_run(ctx, ssm, approvers: list, need: int) -> str:
    """Create a runbook with one approval step then a short sleep, start it, return the run id."""
    doc = ctx.unique_name("sim2real-gate-")
    content = {
        "schemaVersion": "0.3",
        "description": "an approval step ahead of one more step",
        "mainSteps": [
            {"name": "gate", "action": "aws:approve", "timeoutSeconds": 600,
             "inputs": {"Approvers": approvers, "MinRequiredApprovals": need}},
            {"name": "next", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    }
    ssm.create_document(Name=doc, Content=json.dumps(content), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    run_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]

    def _cancel_if_running(rid=run_id) -> None:
        if _status(ssm, rid) not in _DONE:
            ssm.stop_automation_execution(AutomationExecutionId=rid, Type="Cancel")
            _wait_for(ctx, lambda: _status(ssm, rid), lambda s: s in _DONE, "a cancel settling", 120.0)

    ctx.on_cleanup(_cancel_if_running)
    assert _UUID.fullmatch(run_id), f"StartAutomationExecution id is not a UUID ({len(run_id)} chars)"
    return run_id


def _status(ssm, run_id: str) -> str:
    """The run's AutomationExecutionStatus."""
    got = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
    return got["AutomationExecutionStatus"]


def _steps(ssm, run_id: str) -> dict:
    """Each step of the run by name."""
    pages = ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=run_id)
    return {s["StepName"]: s for page in pages for s in page["StepExecutions"]}


def _settled_steps(ctx, ssm, run_id: str) -> dict:
    """The run's steps once its approval step reads a final status (a second view of the run)."""
    return _wait_for(ctx, lambda: _steps(ssm, run_id),
                     lambda st: "gate" in st and st["gate"]["StepStatus"] in _DONE,
                     "the approval step reading a final status", 120.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A gate needing two approvals stays Waiting after one approver's Approve, while a twin needing
    one finishes, and resumes to Success with ApprovalStatus Approved once the second approves.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-approve.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    first_arn = _decider_role(ctx, iam, ctx.unique_name("sim2real-first-"))
    second_arn = _decider_role(ctx, iam, ctx.unique_name("sim2real-second-"))
    first = _as_role(ctx, first_arn)
    second = _as_role(ctx, second_arn)

    single = _gated_run(ctx, ssm, [first_arn], 1)
    quorum = _gated_run(ctx, ssm, [first_arn, second_arn], 2)
    for label, rid in (("single", single), ("quorum", quorum)):
        held = _wait_for(ctx, lambda r=rid: _status(ssm, r), lambda s: s in _DONE or s == "Waiting",
                         f"the {label} run settling")
        assert held == "Waiting", f"the {label} run at its approval step reads {held!r}"

    _decide(first, quorum, "Approve")
    _decide(first, single, "Approve")
    started = time.monotonic()
    single_end = _wait_for(ctx, lambda: _status(ssm, single), lambda s: s in _DONE,
                           "the single-approval twin finishing")
    latency = time.monotonic() - started
    assert single_end == "Success", f"the one-approval twin ended {single_end!r}, expected 'Success'"

    # Hold for three times the twin's own resume latency (at least 10 s) with the quorum unmet.
    window = max(10.0, 3.0 * latency)
    until = time.monotonic() + window
    moved = []
    while time.monotonic() < until:
        now = _status(ssm, quorum)
        if now != "Waiting":
            moved.append(now)
            break
        time.sleep(2)
    assert moved == [], (
        f"a gate needing 2 approvals left Waiting after 1 approval: read {moved!r} within "
        f"{window:.0f}s"
    )

    _decide(second, quorum, "Approve")
    final = _wait_for(ctx, lambda: _status(ssm, quorum), lambda s: s in _DONE, "the quorum run ending")
    assert final == "Success", f"the quorum run ended {final!r} after both approvals, expected 'Success'"
    steps = _settled_steps(ctx, ssm, quorum)
    seen = (steps["gate"]["StepStatus"], steps["gate"].get("Outputs", {}).get("ApprovalStatus"),
            steps["next"]["StepStatus"])
    assert seen == ("Success", ["Approved"], "Success"), (
        f"the quorum run's (gate status, ApprovalStatus, next step) read {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

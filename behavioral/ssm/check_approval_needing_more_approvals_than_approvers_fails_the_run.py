"""approval-needing-more-approvals-than-approvers-fails-the-run."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-needing-more-approvals-than-approvers-fails-the-run"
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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An approval step needing more approvals than it names approvers fails its run at once with
    the step's failure message, while the same step needing one approval waits and can be approved.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-approve.html
    """
    ssm = ctx.client("ssm")
    role_arn = _decider_role(ctx, ctx.client("iam"), ctx.unique_name("sim2real-decider-"))
    decider = _as_role(ctx, role_arn)

    over = _gated_run(ctx, ssm, [role_arn], 2)
    legal = _gated_run(ctx, ssm, [role_arn], 1)

    ended = _wait_for(ctx, lambda: _status(ssm, over), lambda s: s in _DONE or s == "Waiting",
                      "the over-quorum run settling")
    assert ended == "Failed", f"a gate needing 2 of 1 approver reads {ended!r}, expected 'Failed'"
    steps = _settled_steps(ctx, ssm, over)
    gate = steps["gate"]
    seen = (gate["StepStatus"], gate.get("FailureMessage"), steps["next"]["StepStatus"])
    expected = ("Step fails when it is validating and resolving the step inputs. "
                "MinRequiredApprovals (2) exceeds the number of valid approver (1).. "
                "Please refer to Automation Service Troubleshooting Guide for more diagnosis details.")
    assert seen == ("Failed", expected, "Pending"), (
        f"the over-quorum gate reads (status, failure message, next step) {seen!r}"
    )

    held = _wait_for(ctx, lambda: _status(ssm, legal), lambda s: s in _DONE or s == "Waiting",
                     "the legal run settling")
    assert held == "Waiting", f"a gate needing 1 of 1 approver reads {held!r}, expected 'Waiting'"
    _decide(decider, legal, "Approve")
    done = _wait_for(ctx, lambda: _status(ssm, legal), lambda s: s in _DONE, "the legal run ending")
    assert done == "Success", f"the approved legal run ended {done!r}, expected 'Success'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

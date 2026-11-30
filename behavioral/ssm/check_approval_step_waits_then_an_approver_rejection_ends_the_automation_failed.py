"""approval-step-waits-then-an-approver-rejection-ends-the-automation-failed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-step-waits-then-an-approver-rejection-ends-the-automation-failed"
GROUP = "state-machine"
SERVICES = ["ssm"]

_SETTLED = ("Waiting", "Success", "Failed", "TimedOut", "Cancelled")
_TERMINAL = ("Success", "Failed", "TimedOut", "Cancelled")
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)
        value = read()
    return value


def _approver_role(ctx, iam, name: str) -> str:
    """A role this account may assume that can signal and read automations; returns its ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop_role(role=name):
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="signal")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=role)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssm:SendAutomationSignal", "ssm:GetAutomationExecution"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="signal", PolicyDocument=json.dumps(allow))
    return arn


def _assume(sts, role_arn: str) -> dict:
    """Session keys for ``role_arn``, retrying while a new role's trust propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-approver")
            c = got["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("assume_role retries exhausted")


def _signal(ssm, exec_id: str, kind: str) -> None:
    """Send ``kind`` as the approver, retrying while the role's policy propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            ssm.send_automation_signal(AutomationExecutionId=exec_id, SignalType=kind,
                                       Payload={"Comment": ["sim2real decision"]})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An aws:approve step holds its automation Waiting; the named approver's Reject ends it
    Failed with the approval step Failed and the following step never started.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-approve.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    role_arn = _approver_role(ctx, iam, ctx.unique_name("sim2real-approver-"))
    approver = ctx.client("ssm", creds=_assume(ctx.client("sts"), role_arn))

    doc = ctx.unique_name("sim2real-approve-reject-")
    runbook = {
        "schemaVersion": "0.3",
        "description": "sim2real approval gate",
        "mainSteps": [
            {"name": "gate", "action": "aws:approve", "timeoutSeconds": 900,
             "inputs": {"Approvers": [role_arn], "MinRequiredApprovals": 1,
                        "Message": "sim2real gate"}},
            {"name": "afterGate", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    }
    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON",
                        Content=json.dumps(runbook), Tags=[{"Key": "sim2real", "Value": CHECK}])

    def _drop_doc(name=doc):
        try:
            ssm.delete_document(Name=name, Force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    ctx.on_cleanup(_drop_doc)

    exec_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
    assert _EXECUTION_ID.fullmatch(exec_id), (
        f"StartAutomationExecution returned an id of length {len(exec_id)} that is not a UUID"
    )

    def _status(eid=exec_id) -> str:
        got = ssm.get_automation_execution(AutomationExecutionId=eid)
        return got["AutomationExecution"]["AutomationExecutionStatus"]

    def _stop_if_live(eid=exec_id):
        if _status(eid) not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=eid, Type="Cancel")
            _poll(lambda: _status(eid), lambda s: s in _TERMINAL, "a terminal status", 120)

    ctx.on_cleanup(_stop_if_live)

    def _steps(eid=exec_id) -> dict:
        pages = ssm.get_paginator("describe_automation_step_executions").paginate(
            AutomationExecutionId=eid)
        return {s["StepName"]: s for page in pages for s in page["StepExecutions"]}

    held = _poll(_status, lambda s: s in _SETTLED, "a settled automation status", 180)
    assert held == "Waiting", f"an automation at an approval gate reads {held!r}, expected 'Waiting'"
    gate = _steps()["gate"]["StepStatus"]
    assert gate == "Waiting", f"the approval step reads {gate!r}, expected 'Waiting'"

    _signal(approver, exec_id, "Reject")

    final = _poll(_status, lambda s: s in _TERMINAL, "a terminal automation status", 180)
    assert final == "Failed", f"a rejected automation ended {final!r}, expected 'Failed'"
    steps = _steps()
    assert steps["gate"]["StepStatus"] == "Failed", (
        f"the rejected approval step ended {steps['gate']['StepStatus']!r}, expected 'Failed'"
    )
    later = steps.get("afterGate", {}).get("StepStatus")
    assert later == "Pending", (
        f"the step after a rejected gate reads {later!r}, expected 'Pending' (never started)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

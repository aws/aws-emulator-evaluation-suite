"""approval-signal-from-a-principal-not-named-as-approver-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approval-signal-from-a-principal-not-named-as-approver-rejected"
GROUP = "state-machine"
SERVICES = ["ssm"]

_HELD = ("Waiting", "Success", "Failed", "TimedOut", "Cancelled")
_DONE = ("Success", "Failed", "TimedOut", "Cancelled")
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _until(read, ok, label: str, budget_s: float):
    """Read until ``ok(value)``; raise with ``label`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not observed in {budget_s:.0f}s; last {value!r}")
        time.sleep(2)
        value = read()
    return value


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, past a new role's policy propagation.

    An accepted call raises.
    """
    pause = 2.0
    for attempt in range(10):
        try:
            reply = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "AccessDeniedException" and attempt < 9:
                time.sleep(pause)
                pause = min(pause * 1.5, 10.0)
                continue
            return code, exc.response["Error"].get("Message", "")
        raise AssertionError(f"the signal was expected to be refused but was accepted: {reply!r}")
    raise AssertionError("the refusal was never observed")


def _make_signer(ctx, iam, role: str) -> str:
    """Create a role the account can assume with signal and read rights; return its ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _remove(name=role):
        for undo in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="decide"),
                     lambda: iam.delete_role(RoleName=name)):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_remove)
    rights = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssm:SendAutomationSignal", "ssm:GetAutomationExecution"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="decide", PolicyDocument=json.dumps(rights))
    return arn


def _session(sts, arn: str, label: str) -> dict:
    """Keys for a session of ``arn``; a just-created role's trust may take a moment."""
    pause = 2.0
    for attempt in range(10):
        try:
            keys = sts.assume_role(RoleArn=arn, RoleSessionName=label)["Credentials"]
            return {"aws_access_key_id": keys["AccessKeyId"],
                    "aws_secret_access_key": keys["SecretAccessKey"],
                    "aws_session_token": keys["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("no session for the approver role")


def _approve_as(client, exec_id: str) -> None:
    """Approve as the named role, waiting out its inline policy's propagation."""
    pause = 2.0
    for attempt in range(10):
        try:
            client.send_automation_signal(AutomationExecutionId=exec_id, SignalType="Approve")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Only a principal listed in an aws:approve step's Approvers may decide it: an unlisted role's
    Approve is refused and the automation stays Waiting, while the listed approver's resumes it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-approve.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    signer_arn = _make_signer(ctx, iam, ctx.unique_name("sim2real-gatekeeper-"))
    signer = ctx.client("ssm", creds=_session(sts, signer_arn, "sim2real-listed"))
    # A twin role with identical rights that the step does not list.
    outsider_role = ctx.unique_name("sim2real-bystander-")
    outsider_arn = _make_signer(ctx, iam, outsider_role)
    outsider = ctx.client("ssm", creds=_session(sts, outsider_arn, "sim2real-unlisted"))

    doc = ctx.unique_name("sim2real-approver-only-")
    content = {
        "schemaVersion": "0.3",
        "description": "sim2real approver-only gate",
        "mainSteps": [
            {"name": "review", "action": "aws:approve", "timeoutSeconds": 900,
             "inputs": {"Approvers": [signer_arn], "MinRequiredApprovals": 1}},
            {"name": "proceed", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    }
    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON",
                        Content=json.dumps(content), Tags=[{"Key": "sim2real", "Value": CHECK}])

    def _delete_doc(name=doc):
        try:
            ssm.delete_document(Name=name, Force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    ctx.on_cleanup(_delete_doc)

    exec_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
    assert _EXECUTION_ID.fullmatch(exec_id), (
        f"StartAutomationExecution returned an id of length {len(exec_id)} that is not a UUID"
    )

    def _state(eid=exec_id) -> str:
        got = ssm.get_automation_execution(AutomationExecutionId=eid)["AutomationExecution"]
        return got["AutomationExecutionStatus"]

    def _cancel_unfinished(eid=exec_id):
        if _state(eid) not in _DONE:
            ssm.stop_automation_execution(AutomationExecutionId=eid, Type="Cancel")
            _until(lambda: _state(eid), lambda s: s in _DONE, "a finished execution", 120)

    ctx.on_cleanup(_cancel_unfinished)

    def _step_states(eid=exec_id) -> dict:
        pages = ssm.get_paginator("describe_automation_step_executions").paginate(
            AutomationExecutionId=eid)
        return {s["StepName"]: s["StepStatus"] for page in pages for s in page["StepExecutions"]}

    held = _until(_state, lambda s: s in _HELD, "a held or finished execution", 180)
    assert held == "Waiting", f"the gated automation reads {held!r}, expected 'Waiting'"

    code, message = _refused(lambda: outsider.send_automation_signal(
        AutomationExecutionId=exec_id, SignalType="Approve"))
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{outsider_role}/sim2real-unlisted"
    # The message names both principals; grade its wording with each replaced by a placeholder.
    wording = message.replace(caller, "<caller>").replace(signer_arn, "<approver>")
    got = (code, wording)
    expected = (
        "InvalidAutomationSignalException",
        "<caller> is not in the approver list of step review. Valid approvers: [<approver>].",
    )
    assert got == expected, (
        f"an Approve from a principal outside Approvers answered code {code!r} with wording "
        f"{wording!r} once the caller and approver ARNs are replaced"
    )
    after_refusal = (_state(), _step_states())
    assert after_refusal == ("Waiting", {"review": "Waiting", "proceed": "Pending"}), (
        f"after the refused Approve the execution and steps read {after_refusal!r}"
    )

    _approve_as(signer, exec_id)
    final = _until(_state, lambda s: s in _DONE, "a finished execution", 180)
    assert final == "Success", f"the approved automation ended {final!r}, expected 'Success'"
    steps = _step_states()
    assert steps == {"review": "Success", "proceed": "Success"}, (
        f"after the listed approver's Approve the steps read {steps!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

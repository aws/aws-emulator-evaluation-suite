"""script-policy-missing-document-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "script-policy-missing-document-rejected"
GROUP = "pre-post-scripts"
SERVICES = ["dlm", "ssm"]

_SCHEDULE = "sim2real-nightly"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected CreateLifecyclePolicy to be refused, it returned {result!r}")


def _command_content() -> str:
    command = {
        "type": "String",
        "default": "dry-run",
        "description": "Which phase to run.",
        "allowedValues": ["pre-script", "post-script", "dry-run"],
    }
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Freeze and thaw hooks around a snapshot.",
        "parameters": {
            "executionId": {"type": "String", "default": "None", "description": "Run id."},
            "command": command,
        },
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "phase",
            "inputs": {"runCommand": ["echo phase {{ command }}"]},
        }],
    })


def _dlm_role(ctx, iam, document_arn):
    """A role DLM may assume whose only permission is reading the one document."""
    name = ctx.unique_name("sim2real-xsvc-dlmscr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "dlm.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:GetDocument", "Resource": document_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-document", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-document"), "NoSuchEntity"
    ))
    return arn


def _create_policy(ctx, dlm, role_arn, description, details, settling=None):
    """CreateLifecyclePolicy, waiting out the role's read grant and, when given, the
    ``settling`` refusal of a document change DLM has not seen yet."""
    delay = 2.0
    for attempt in range(8):
        try:
            policy_id = dlm.create_lifecycle_policy(
                ExecutionRoleArn=role_arn,
                Description=description,
                State="DISABLED",
                PolicyDetails=details,
                Tags={"sim2real": CHECK},
            )["PolicyId"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidRequestException" and err.get(
                "Message", ""
            ).startswith("Unable to use ARN")
            propagating = propagating or (
                settling is not None and err.get("Message") == settling
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(
            lambda pid=policy_id: dlm.delete_lifecycle_policy(PolicyId=pid),
            "ResourceNotFoundException",
        ))
        return policy_id
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A script policy naming an SSM document that does not exist is refused; after a Command
    document of that name is created, the identical create succeeds and names it.

    Reference: https://docs.aws.amazon.com/dlm/latest/APIReference/API_Script.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    dlm = ctx.client("dlm")

    doc = ctx.unique_name("sim2real-xsvc-later-")
    role_arn = _dlm_role(ctx, iam, f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{doc}")
    target_value = ctx.unique_name("later-")
    details = {
        "PolicyType": "EBS_SNAPSHOT_MANAGEMENT",
        "ResourceTypes": ["INSTANCE"],
        "TargetTags": [{"Key": "sim2real-dlm-target", "Value": target_value}],
        "Schedules": [{
            "Name": _SCHEDULE,
            "CreateRule": {
                "Interval": 12,
                "IntervalUnit": "HOURS",
                "Times": ["01:30"],
                "Scripts": [{"ExecutionHandler": doc}],
            },
            "RetainRule": {"Count": 2},
        }],
    }
    description = ctx.unique_name("sim2real-later-")

    code, message = _refusal(lambda: _create_policy(ctx, dlm, role_arn, description, details))
    assert code == "InvalidRequestException", f"expected InvalidRequestException, got {code!r}"
    expected = (
        f"The following parameter(s) are invalid: ExecutionHandler {{{doc}}} for "
        f"ExecutionHandlerService {{AWS_SYSTEMS_MANAGER}} in CreateRule.Scripts for Schedule "
        f"{{{_SCHEDULE}}}. The specified SSM document does not exist."
    )
    assert message == expected, f"unexpected refusal message: {message!r}"
    listed = dlm.get_lifecycle_policies(
        ResourceTypes=["INSTANCE"], TargetTags=[f"sim2real-dlm-target={target_value}"]
    )["Policies"]
    assert listed == [], f"the refused create left {len(listed)} policy(ies) on the target tag"

    ssm.create_document(
        Name=doc,
        Content=_command_content(),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    policy_id = _create_policy(ctx, dlm, role_arn, description, details, settling=expected)
    policy = dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"]
    rule = policy["PolicyDetails"]["Schedules"][0]["CreateRule"]
    handlers = [s.get("ExecutionHandler") for s in rule.get("Scripts") or []]
    assert handlers == [doc], f"expected the new document as the one handler, got {handlers!r}"
    listed = _listed_on_target(dlm, target_value, policy_id)
    assert listed == [policy_id], f"expected only the new policy on the target tag, got {len(listed)}"


def _listed_on_target(dlm, target_value, policy_id, budget_s=60.0):
    """Policy ids on the target tag, polled until the new policy is listed or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = [
            p["PolicyId"]
            for p in dlm.get_lifecycle_policies(
                ResourceTypes=["INSTANCE"], TargetTags=[f"sim2real-dlm-target={target_value}"]
            )["Policies"]
        ]
        if policy_id in listed or time.monotonic() > deadline:
            return listed
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

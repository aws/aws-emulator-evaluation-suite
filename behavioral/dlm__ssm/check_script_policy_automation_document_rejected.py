"""script-policy-automation-document-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "script-policy-automation-document-rejected"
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


_AUTOMATION = json.dumps({
    "schemaVersion": "0.3",
    "description": "Pause briefly.",
    "mainSteps": [{"action": "aws:sleep", "name": "pause", "inputs": {"Duration": "PT1S"}}],
})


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


def _dlm_role(ctx, iam, document_arns):
    """A role DLM may assume whose only permission is reading the given documents."""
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
        "Statement": [{"Effect": "Allow", "Action": "ssm:GetDocument", "Resource": document_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-document", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-document"), "NoSuchEntity"
    ))
    return arn


def _create_policy(ctx, dlm, role_arn, description, details):
    """CreateLifecyclePolicy, waiting out the new role's read grant becoming effective."""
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
    """A script policy whose ExecutionHandler names an Automation document is refused because DLM
    runs scripts only from Command documents; the same policy naming a Command document is created.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/automate-app-consistent-backups.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    dlm = ctx.client("dlm")

    command_doc = ctx.unique_name("sim2real-xsvc-cmd-")
    ssm.create_document(
        Name=command_doc,
        Content=_command_content(),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=command_doc), "InvalidDocument"))
    automation_doc = ctx.unique_name("sim2real-xsvc-auto-")
    ssm.create_document(
        Name=automation_doc,
        Content=_AUTOMATION,
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=automation_doc), "InvalidDocument"))
    arn_base = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/"
    role_arn = _dlm_role(ctx, iam, [arn_base + command_doc, arn_base + automation_doc])

    def details(handler, target_value):
        return {
            "PolicyType": "EBS_SNAPSHOT_MANAGEMENT",
            "ResourceTypes": ["INSTANCE"],
            "TargetTags": [{"Key": "sim2real-dlm-target", "Value": target_value}],
            "Schedules": [{
                "Name": _SCHEDULE,
                "CreateRule": {
                    "Interval": 24,
                    "IntervalUnit": "HOURS",
                    "Times": ["03:00"],
                    "Scripts": [{"ExecutionHandler": handler}],
                },
                "RetainRule": {"Count": 1},
            }],
        }

    control_target = ctx.unique_name("cmd-")
    policy_id = _create_policy(
        ctx, dlm, role_arn, ctx.unique_name("sim2real-cmd-"), details(command_doc, control_target)
    )
    rule = dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"]["PolicyDetails"]["Schedules"][0]
    handlers = [s.get("ExecutionHandler") for s in rule["CreateRule"].get("Scripts") or []]
    assert handlers == [command_doc], f"expected the Command document as handler, got {handlers!r}"

    refused_target = ctx.unique_name("auto-")
    code, message = _refusal(lambda: _create_policy(
        ctx, dlm, role_arn, ctx.unique_name("sim2real-auto-"), details(automation_doc, refused_target)
    ))
    assert code == "InvalidRequestException", f"expected InvalidRequestException, got {code!r}"
    expected = (
        f"The following parameter(s) are invalid: Document type {{Automation}} for ExecutionHandler "
        f"{{{automation_doc}}} for ExecutionHandlerService {{AWS_SYSTEMS_MANAGER}} in "
        f"CreateRule.Scripts for Schedule {{{_SCHEDULE}}}. The specified SSM document must have a "
        f"document type of 'Command'."
    )
    assert message == expected, f"unexpected refusal message: {message!r}"

    doc_type = ssm.describe_document(Name=automation_doc)["Document"]["DocumentType"]
    assert doc_type == "Automation", f"expected the refused handler to be an Automation document, got {doc_type!r}"
    listed = dlm.get_lifecycle_policies(
        ResourceTypes=["INSTANCE"], TargetTags=[f"sim2real-dlm-target={refused_target}"]
    )["Policies"]
    assert listed == [], f"the refused create left {len(listed)} policy(ies) on its target tag"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

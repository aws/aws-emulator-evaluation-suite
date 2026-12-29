"""script-policy-role-without-document-read-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "script-policy-role-without-document-read-rejected"
GROUP = "pre-post-scripts"
SERVICES = ["dlm", "iam", "ssm"]

_SCHEDULE = "sim2real-hourly-hooks"
_GRANT = "document-read"


def _teardown(undo, *not_found: str):
    """Cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the create to be refused, it returned {result!r}")


def _hooks_document(ssm, name, tag_value):
    content = {
        "schemaVersion": "2.2",
        "description": "Snapshot phase hooks.",
        "parameters": {
            "executionId": {"type": "String", "default": "None", "description": "Run id."},
            "command": {
                "type": "String",
                "default": "dry-run",
                "description": "Phase selector.",
                "allowedValues": ["pre-script", "post-script", "dry-run"],
            },
        },
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "hook",
            "inputs": {"runCommand": ["printf '%s\\n' {{ command }}"]},
        }],
    }
    ssm.create_document(
        Name=name,
        Content=json.dumps(content),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": tag_value}],
    )


def _grant(iam, role, resources):
    statement = {"Effect": "Allow", "Action": "ssm:GetDocument", "Resource": resources}
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_GRANT,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )


def _granted(iam, role, want, budget_s=60.0):
    """The grant's Resource list, polled until it equals ``want`` or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        doc = iam.get_role_policy(RoleName=role, PolicyName=_GRANT)["PolicyDocument"]
        resources = doc["Statement"][0]["Resource"]
        resources = [resources] if isinstance(resources, str) else resources
        if sorted(resources) == want or time.monotonic() > deadline:
            return resources
        time.sleep(2.0)


def _details(handler, target_value):
    return {
        "PolicyType": "EBS_SNAPSHOT_MANAGEMENT",
        "ResourceTypes": ["INSTANCE"],
        "TargetTags": [{"Key": "sim2real-dlm-hooks", "Value": target_value}],
        "Schedules": [{
            "Name": _SCHEDULE,
            "CreateRule": {
                "Interval": 24,
                "IntervalUnit": "HOURS",
                "Times": ["05:00"],
                "Scripts": [{"ExecutionHandler": handler}],
            },
            "RetainRule": {"Count": 1},
        }],
    }


def _create(ctx, dlm, role_arn, description, details, *, wait_for_grant):
    """CreateLifecyclePolicy; with ``wait_for_grant`` it retries while a fresh grant propagates."""
    attempts = 8 if wait_for_grant else 1
    delay = 2.0
    for attempt in range(attempts):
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
            denied = err["Code"] == "InvalidRequestException" and err.get(
                "Message", ""
            ).startswith("Unable to use ARN")
            if not denied or attempt == attempts - 1:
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
    """DLM reads a script policy's SSM document with the execution role: a role allowed
    ssm:GetDocument on one document only is refused for another, and accepted once it may read it.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/automate-app-consistent-backups.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    dlm = ctx.client("dlm")

    readable = ctx.unique_name("sim2real-xsvc-readable-")
    _hooks_document(ssm, readable, CHECK)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=readable), "InvalidDocument"))
    hidden = ctx.unique_name("sim2real-xsvc-hidden-")
    _hooks_document(ssm, hidden, CHECK)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=hidden), "InvalidDocument"))
    arn_base = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/"

    role = ctx.unique_name("sim2real-xsvc-dlmread-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "dlm.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant(iam, role, [arn_base + readable])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_GRANT), "NoSuchEntity"
    ))

    # The control proves the role is assumable and its grant effective before the refusal.
    control_id = _create(
        ctx, dlm, role_arn, ctx.unique_name("sim2real-readable-"),
        _details(readable, ctx.unique_name("readable-")), wait_for_grant=True,
    )
    control = dlm.get_lifecycle_policy(PolicyId=control_id)["Policy"]
    control_rule = control["PolicyDetails"]["Schedules"][0]["CreateRule"]
    assert [s.get("ExecutionHandler") for s in control_rule.get("Scripts") or []] == [readable], (
        f"expected the readable document as handler, got {control_rule.get('Scripts')!r}"
    )

    target_value = ctx.unique_name("hidden-")
    description = ctx.unique_name("sim2real-hidden-")
    details = _details(hidden, target_value)
    code, message = _refused(
        lambda: _create(ctx, dlm, role_arn, description, details, wait_for_grant=False)
    )
    assert code == "InvalidRequestException", f"expected InvalidRequestException, got {code!r}"
    expected = (
        f"Unable to use ARN {{{role_arn}}} to perform SSM.GetDocument on document {{{hidden}}}."
    )
    assert message == expected, f"unexpected refusal message: {message!r}"
    listed = dlm.get_lifecycle_policies(
        ResourceTypes=["INSTANCE"], TargetTags=[f"sim2real-dlm-hooks={target_value}"]
    )["Policies"]
    assert listed == [], f"the refused create left {len(listed)} policy(ies) on its target tag"

    _grant(iam, role, [arn_base + readable, arn_base + hidden])
    both = sorted([arn_base + readable, arn_base + hidden])
    resources = _granted(iam, role, both)
    assert sorted(resources) == both, (
        f"expected the grant to name both documents, got {resources!r}"
    )

    policy_id = _create(ctx, dlm, role_arn, description, details, wait_for_grant=True)
    rule = dlm.get_lifecycle_policy(PolicyId=policy_id)["Policy"]["PolicyDetails"]["Schedules"][0]
    handlers = [s.get("ExecutionHandler") for s in rule["CreateRule"].get("Scripts") or []]
    assert handlers == [hidden], f"expected the now-readable document as handler, got {handlers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

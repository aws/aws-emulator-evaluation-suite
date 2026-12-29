"""disable-validation-needs-only-create-change-set-permission."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-validation-needs-only-create-change-set-permission"
GROUP = "auth"
SERVICES = ["cloudformation"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
# A key the queue schema does not define: pre-deployment validation refuses it.
_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Outbox": {"Type": "AWS::SQS::Queue", "Properties": {"ExpiryHours": 6}}},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and poll it to DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 180
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended {status!r}")
        time.sleep(2)


def _drop_role(iam, name: str) -> None:
    """Remove the role's inline policies, then the role."""
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _assumed(ctx, role_arn: str):
    """``(session ARN, cloudformation client)`` for a session of the role."""
    sts = ctx.client("sts")
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="changeset-author")
            break
        except ClientError as exc:
            # A new role's trust reaches STS a few seconds after CreateRole returns.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    creds = got["Credentials"]
    client = ctx.client("cloudformation", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    return got["AssumedRoleUser"]["Arn"], client


def _create_as(ctx, cfn_as, cfn, **extra) -> dict:
    """CreateChangeSet as the session for a fresh stack, retrying while its policy propagates."""
    stack_name = ctx.unique_name("sim2real-cfn-novalid-")
    for attempt in range(8):
        try:
            made = cfn_as.create_change_set(
                StackName=stack_name, ChangeSetName="draft", ChangeSetType="CREATE",
                TemplateBody=_TEMPLATE, Tags=_TAGS, **extra)
            break
        except ClientError as exc:
            # The inline policy applies a few seconds after PutRolePolicy returns.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda s=made["StackId"]: _drop_stack(cfn, s), "ValidationError"))
    arn = rf"arn:aws[-a-z]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(arn + r"changeSet/draft/[0-9a-f-]+", made["Id"]), (
        f"CreateChangeSet returned id {made['Id']!r}")
    assert re.fullmatch(arn + rf"stack/{re.escape(stack_name)}/[0-9a-f-]+", made["StackId"]), (
        f"CreateChangeSet returned stack id {made['StackId']!r}")
    return made


def _settled(cfn, cs_arn: str) -> dict:
    """Poll a change set until CREATE_COMPLETE or FAILED; return its description."""
    deadline = time.monotonic() + 180
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after 180s")
        time.sleep(2)


def _validation_rows(cfn, cs_arn: str) -> list:
    """The VALIDATION_ERROR rows DescribeEvents lists for the change set."""
    rows, token = [], None
    while True:
        page = cfn.describe_events(ChangeSetName=cs_arn, **({"NextToken": token} if token else {}))
        rows.extend(e for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        token = page.get("NextToken")
        if not token:
            return rows


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role allowed only cloudformation:CreateChangeSet may pass DisableValidation: its change set
    with a key the schema lacks is created with no validation row, while the same request without
    the flag fails validation, and the session still cannot delete what it made.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html"""
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cfn-novalid-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="author", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudformation:CreateChangeSet", "Resource": "*"}]}))
    session_arn, cfn_as = _assumed(ctx, role_arn)
    assert re.fullmatch(rf"arn:aws[-a-z]*:sts::{ctx.account}:assumed-role/{re.escape(role)}/changeset-author",
                        session_arn), f"AssumeRole returned session {session_arn!r}"

    skipped = _create_as(ctx, cfn_as, cfn, DisableValidation=True)
    desc = _settled(cfn, skipped["Id"])
    assert (desc["Status"], desc["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the change set made with DisableValidation ended {(desc['Status'], desc['ExecutionStatus'])!r}")
    planned = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
               for c in desc["Changes"]]
    assert planned == [("Outbox", "Add")], f"the unvalidated change set planned {planned!r}"
    rows = _validation_rows(cfn, skipped["Id"])
    assert rows == [], f"DisableValidation still produced validation rows: {rows!r}"

    checked = _create_as(ctx, cfn_as, cfn)
    desc2 = _settled(cfn, checked["Id"])
    assert (desc2["Status"], desc2["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the same change set without the flag ended {(desc2['Status'], desc2['ExecutionStatus'])!r}")
    rows2 = [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
              e.get("ValidationPath")) for e in _validation_rows(cfn, checked["Id"])]
    assert rows2 == [("Outbox", "PROPERTY_VALIDATION", "FAILED", "/Resources/Outbox/Properties/ExpiryHours")], (
        f"the validated change set's rows were {rows2!r}")

    try:
        answer = cfn_as.delete_change_set(ChangeSetName=skipped["Id"])
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the session deleted a change set it holds no permission for: {answer!r}")
    assert refused == ("AccessDenied", (
        f"User: {session_arn} is not authorized to perform: cloudformation:DeleteChangeSet on resource: "
        f"{skipped['StackId']} because no identity-based policy allows the cloudformation:DeleteChangeSet action")), (
        f"DeleteChangeSet as the session answered {refused!r}")
    still = cfn.describe_change_set(ChangeSetName=skipped["Id"])["Status"]
    assert still == "CREATE_COMPLETE", f"the refused delete left the change set {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

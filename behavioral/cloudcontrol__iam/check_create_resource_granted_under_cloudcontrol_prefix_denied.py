"""create-resource-granted-under-cloudcontrol-prefix-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-granted-under-cloudcontrol-prefix-denied"
GROUP = "authorization"
SERVICES = ["cloudcontrol", "iam"]

LOG_GROUP_TYPE = "AWS::Logs::LogGroup"
POLICY_NAME = "cloud-control-caller"
# What the log group handler itself calls (its schema's create and read handlers).
HANDLER_ACTIONS = [
    "logs:CreateLogGroup",
    "logs:DescribeLogGroups",
    "logs:PutRetentionPolicy",
    "logs:TagResource",
    "logs:ListTagsForResource",
    "logs:GetDataProtectionPolicy",
    "logs:DescribeIndexPolicies",
    "logs:DescribeResourcePolicies",
]
CONTROL_OPS = ["CreateResource", "GetResource", "GetResourceRequestStatus"]


def _cleanup(undo, *gone_codes):
    """Run ``undo``; only ``gone_codes`` count as already deleted, any other failure raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _refused(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {out!r}")


def _with_iam_retry(call, code: str):
    """``call()`` retried at most 10 times while a fresh role or grant still answers ``code``."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 15))
    raise AssertionError("unreachable")


def _caller_role(ctx, iam, name: str, prefix: str) -> str:
    """Role ``name`` this account may assume, granting the Cloud Control calls under ``prefix``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    actions = [f"{prefix}:{op}" for op in CONTROL_OPS] + HANDLER_ACTIONS
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_cleanup(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=POLICY_NAME), "NoSuchEntity"))
    return arn


def _session(ctx, sts, role_arn: str):
    """A Cloud Control client signed by a new session of ``role_arn``, and that session's ARN."""
    assumed = _with_iam_retry(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=CHECK[:64]), "AccessDenied")
    keys = assumed["Credentials"]
    client = ctx.client("cloudcontrol", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return client, assumed["AssumedRoleUser"]["Arn"]


def _terminal(cc, token: str, budget_s: float) -> dict:
    """The request's ProgressEvent once it leaves PENDING and IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _native_groups(logs, name: str) -> list:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return [g for page in pages for g in page["logGroups"] if g["logGroupName"] == name]


def _desired(name: str) -> str:
    return json.dumps({"LogGroupName": name, "RetentionInDays": 1,
                       "Tags": [{"Key": "sim2real", "Value": CHECK}]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResource is authorized as cloudformation:CreateResource, not under a cloudcontrol
    prefix: a grant naming cloudcontrol:CreateResource is AccessDeniedException and creates no log
    group, while the twin grant under cloudformation: creates one.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    logs = ctx.client("logs")
    granted_role = ctx.unique_name("sim2real-xsvc-ccpfx-ok-")
    refused_role = ctx.unique_name("sim2real-xsvc-ccpfx-no-")
    made = ctx.unique_name("sim2real-xsvc-ccpfx-lg-ok-")
    blocked = ctx.unique_name("sim2real-xsvc-ccpfx-lg-no-")

    granted_arn = _caller_role(ctx, iam, granted_role, "cloudformation")
    refused_arn = _caller_role(ctx, iam, refused_role, "cloudcontrol")
    stored = iam.get_role_policy(RoleName=refused_role, PolicyName=POLICY_NAME)["PolicyDocument"]
    stored_actions = stored["Statement"][0]["Action"]
    assert "cloudcontrol:CreateResource" in stored_actions, (
        f"IAM stored the cloudcontrol-prefixed grant with actions {stored_actions!r}"
    )
    ctx.on_cleanup(_cleanup(lambda: logs.delete_log_group(logGroupName=made),
                            "ResourceNotFoundException"))
    ctx.on_cleanup(_cleanup(lambda: logs.delete_log_group(logGroupName=blocked),
                            "ResourceNotFoundException"))

    # Positive control: the cloudformation-prefixed grant creates its log group.
    granted, _ = _session(ctx, sts, granted_arn)
    started = _with_iam_retry(
        lambda: granted.create_resource(TypeName=LOG_GROUP_TYPE, DesiredState=_desired(made)),
        "AccessDeniedException",
    )["ProgressEvent"]
    left = ctx.time_left()
    left = 240.0 if left is None else left
    done = _terminal(granted, started["RequestToken"], max(10.0, min(180.0, left - 60.0)))
    assert (done["OperationStatus"], done.get("Identifier")) == ("SUCCESS", made), (
        f"the cloudformation-prefixed grant did not create its group: {done!r}"
    )
    native = _native_groups(logs, made)
    assert [(g["logGroupName"], g.get("retentionInDays")) for g in native] == [(made, 1)], (
        f"CloudWatch Logs reports {native!r} for the group Cloud Control created"
    )

    refused, caller = _session(ctx, sts, refused_arn)
    session = (rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(refused_role)}/"
               rf"{re.escape(CHECK[:64])}")
    assert re.fullmatch(session, caller), (
        f"assumed-role ARN has an unexpected shape: {caller!r}"
    )
    got = _refused(
        lambda: refused.create_resource(TypeName=LOG_GROUP_TYPE, DesiredState=_desired(blocked)))
    partition = caller.split(":")[1]
    scope = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:resource/*"
    want = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: cloudformation:CreateResource on resource: "
        f"{scope} because no identity-based policy allows the cloudformation:CreateResource action",
    )
    assert got == want, f"expected {want!r}, got {got!r}"
    assert _native_groups(logs, blocked) == [], "a refused CreateResource still made a log group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

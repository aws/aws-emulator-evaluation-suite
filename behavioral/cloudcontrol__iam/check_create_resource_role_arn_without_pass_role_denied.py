"""create-resource-role-arn-without-pass-role-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-role-arn-without-pass-role-denied"
GROUP = "authorization"
SERVICES = ["cloudcontrol", "iam"]

LOG_GROUP_TYPE = "AWS::Logs::LogGroup"
CALLER_POLICY = "caller-grants"
SERVICE_POLICY = "log-group-handler"
# The log group handler's own calls (its schema's create and read handlers).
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
CONTROL = ["cloudformation:CreateResource", "cloudformation:GetResourceRequestStatus"]


def _guarded(undo, *gone_codes):
    """A teardown calling ``undo``; ``gone_codes`` mean already deleted, anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _denial(fn):
    """(code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _statement(actions, resource="*") -> dict:
    return {"Effect": "Allow", "Action": actions, "Resource": resource}


def _doc(*statements) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _make_role(ctx, iam, name, principal, policy_name, policy) -> str:
    """Role ``name`` trusting ``principal`` with one inline policy; both deletes registered."""
    trust = _doc({"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName=policy_name, PolicyDocument=policy)
    ctx.on_cleanup(_guarded(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy_name), "NoSuchEntity"))
    return arn


def _retry_while(call, code: str):
    """``call()`` retried at most 10 times while IAM propagation still answers ``code``."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 15))
    raise AssertionError("unreachable")


def _signed_as(ctx, sts, role_arn: str):
    """(Cloud Control client, session ARN) for a newly assumed session of ``role_arn``."""
    out = _retry_while(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=CHECK[:64]), "AccessDenied")
    keys = out["Credentials"]
    client = ctx.client("cloudcontrol", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return client, out["AssumedRoleUser"]["Arn"]


def _settled(cc, token: str, budget_s: float) -> dict:
    """The request's ProgressEvent once it is no longer PENDING or IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _groups_named(logs, name: str) -> list:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return [g for page in pages for g in page["logGroups"] if g["logGroupName"] == name]


def _desired(name: str) -> str:
    return json.dumps({"LogGroupName": name, "RetentionInDays": 1,
                       "Tags": [{"Key": "sim2real", "Value": CHECK}]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RoleArn on CreateResource needs iam:PassRole on that role: a caller holding
    cloudformation:CreateResource but not iam:PassRole is AccessDeniedException and no log group
    is made, while a twin caller granted iam:PassRole on exactly that role creates one through it.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    logs = ctx.client("logs")
    service_name = ctx.unique_name("sim2real-xsvc-ccsvc-")
    passer_name = ctx.unique_name("sim2real-xsvc-ccpass-")
    plain_name = ctx.unique_name("sim2real-xsvc-ccplain-")
    made = ctx.unique_name("sim2real-xsvc-ccpass-lg-ok-")
    blocked = ctx.unique_name("sim2real-xsvc-ccpass-lg-no-")

    service_arn = _make_role(
        ctx, iam, service_name, {"Service": "cloudformation.amazonaws.com"}, SERVICE_POLICY,
        _doc(_statement(HANDLER_ACTIONS)),
    )
    account_root = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    passer_arn = _make_role(ctx, iam, passer_name, account_root, CALLER_POLICY,
                            _doc(_statement(CONTROL), _statement(["iam:PassRole"], service_arn)))
    plain_arn = _make_role(ctx, iam, plain_name, account_root, CALLER_POLICY,
                           _doc(_statement(CONTROL)))
    ctx.on_cleanup(_guarded(lambda: logs.delete_log_group(logGroupName=made),
                            "ResourceNotFoundException"))
    ctx.on_cleanup(_guarded(lambda: logs.delete_log_group(logGroupName=blocked),
                            "ResourceNotFoundException"))

    # Positive control: the caller allowed to pass the role creates its group through it.
    passer, _ = _signed_as(ctx, sts, passer_arn)
    started = _retry_while(lambda: passer.create_resource(
        TypeName=LOG_GROUP_TYPE, DesiredState=_desired(made), RoleArn=service_arn),
        "AccessDeniedException")["ProgressEvent"]
    left = ctx.time_left()
    left = 240.0 if left is None else left
    done = _settled(passer, started["RequestToken"], max(10.0, min(180.0, left - 60.0)))
    assert (done["OperationStatus"], done.get("Identifier")) == ("SUCCESS", made), (
        f"the caller holding iam:PassRole did not create its group: {done!r}"
    )
    native = _groups_named(logs, made)
    assert [(g["logGroupName"], g.get("retentionInDays")) for g in native] == [(made, 1)], (
        f"CloudWatch Logs reports {native!r} for the group made through the service role"
    )

    plain, caller = _signed_as(ctx, sts, plain_arn)
    session = (rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(plain_name)}/"
               rf"{re.escape(CHECK[:64])}")
    assert re.fullmatch(session, caller), (
        f"assumed-role ARN has an unexpected shape: {caller!r}"
    )
    got = _denial(lambda: plain.create_resource(
        TypeName=LOG_GROUP_TYPE, DesiredState=_desired(blocked), RoleArn=service_arn))
    want = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: iam:PassRole on resource: {service_arn} "
        "because no identity-based policy allows the iam:PassRole action",
    )
    assert got == want, f"expected {want!r}, got {got!r}"
    assert _groups_named(logs, blocked) == [], "a refused CreateResource still made a log group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""create-ip-group-request-tag-condition-mismatch-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ip-group-request-tag-condition-mismatch-denied"
GROUP = "authorization"
SERVICES = ["iam", "sts", "workspaces"]

_TEAM = "sim2real-team"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused, yet it returned {got!r}")


def _settled(ctx, call, waiting_on: set[str]):
    """``call()`` retried with backoff while a new role or its policy is not yet visible."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in waiting_on or attempt == 9 or (ctx.time_left() or 900.0) < 60:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable: the last attempt re-raises")


def _groups_named(ws, name: str) -> list[dict]:
    """Every IP group in the Region whose name is ``name``, paged to the end."""
    found, token = [], None
    while True:
        page = ws.describe_ip_groups(**({"NextToken": token} if token else {}))
        found += [g for g in page.get("Result", []) if g["groupName"] == name]
        token = page.get("NextToken")
        if not token:
            return found


def _delete_named(ws, name: str) -> None:
    for g in _groups_named(ws, name):
        _teardown(lambda gid=g["groupId"]: ws.delete_ip_group(GroupId=gid),
                  "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under an allow conditioned on aws:RequestTag/<key> = blue, CreateIpGroup tagged red is
    refused (AccessDeniedException) and no group of that name exists, while the same request
    tagged blue creates a group that carries the blue tag.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_workspaces.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_tags.html
    """
    ws = ctx.client("workspaces")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-reqtag-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="create-blue", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "workspaces:DescribeIpGroups", "Resource": "*"},
            {"Effect": "Allow", "Action": ["workspaces:CreateIpGroup", "workspaces:CreateTags"],
             "Resource": "*",
             "Condition": {"StringEquals": {f"aws:RequestTag/{_TEAM}": "blue"}}}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="create-blue"), "NoSuchEntity"))

    session_name = "creates-blue-only"
    out = _settled(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=900), {"AccessDenied"})
    session_arn = out["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session_name}", (
        f"the session ARN has an unexpected form ending {session_arn.rsplit('/', 1)[-1]!r}")
    c = out["Credentials"]
    scoped = ctx.client("workspaces", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    # The role's policy has reached WorkSpaces once DescribeIpGroups is answered.
    _settled(ctx, lambda: scoped.describe_ip_groups(),
             {"AccessDeniedException", "UnrecognizedClientException"})

    red = ctx.unique_name("sim2real-reqtag-red-")
    ctx.on_cleanup(lambda: _delete_named(ws, red))  # in case the refusal is not honoured
    denied = _refusal(lambda: scoped.create_ip_group(
        GroupName=red, GroupDesc="sim2real request tag",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _TEAM, "Value": "red"}]))
    assert denied == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: workspaces:CreateIpGroup on resource: "
        f"arn:aws:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/* because no "
        f"identity-based policy allows the workspaces:CreateIpGroup action",
    ), f"CreateIpGroup tagged red should be refused by the tag condition; got {denied!r}"
    assert _groups_named(ws, red) == [], "a refused CreateIpGroup must not leave a group behind"

    blue = ctx.unique_name("sim2real-reqtag-blue-")
    gid = scoped.create_ip_group(
        GroupName=blue, GroupDesc="sim2real request tag",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _TEAM, "Value": "blue"}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ws.delete_ip_group(GroupId=gid), "ResourceNotFoundException"))
    assert gid.startswith("wsipg-"), f"CreateIpGroup returned an id of unexpected form {gid!r}"
    listed = [g["groupId"] for g in _groups_named(ws, blue)]
    assert listed == [gid], f"the blue group should be listed once under its id; listed {listed!r}"
    got = {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=gid)["TagList"]}
    assert got == {"sim2real": CHECK, _TEAM: "blue"}, f"the blue group carries tags {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

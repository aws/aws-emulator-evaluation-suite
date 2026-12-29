"""delete-ip-group-resource-tag-condition-mismatch-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-ip-group-resource-tag-condition-mismatch-denied"
GROUP = "authorization"
SERVICES = ["iam", "sts", "workspaces"]

_OWNER = "sim2real-owner"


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
    """``call()`` retried with backoff while new IAM or tag state is not yet visible."""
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


def _ids(ws, group_id: str) -> list[str]:
    return [g["groupId"] for g in ws.describe_ip_groups(GroupIds=[group_id]).get("Result", [])]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under an allow on DeleteIpGroup conditioned on aws:ResourceTag/<key> = blue, a group tagged
    red is refused (AccessDeniedException) and still listed, a blue group is deleted, and once the
    red group is retagged blue the same session deletes it too.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_workspaces.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_tags.html
    """
    ws = ctx.client("workspaces")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    groups = {}
    for owner in ("blue", "red"):
        gid = ws.create_ip_group(
            GroupName=ctx.unique_name(f"sim2real-restag-{owner}-"), GroupDesc="sim2real owner",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _OWNER, "Value": owner}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ws.delete_ip_group(GroupId=g),
                                 "ResourceNotFoundException"))
        assert gid.startswith("wsipg-"), f"CreateIpGroup returned an id of unexpected form {gid!r}"
        groups[owner] = gid

    role = ctx.unique_name("sim2real-restag-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="delete-blue", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "workspaces:DescribeIpGroups", "Resource": "*"},
            {"Effect": "Allow", "Action": "workspaces:DeleteIpGroup", "Resource": "*",
             "Condition": {"StringEquals": {f"aws:ResourceTag/{_OWNER}": "blue"}}}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="delete-blue"), "NoSuchEntity"))

    session_name = "deletes-blue-only"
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
    _settled(ctx, lambda: scoped.describe_ip_groups(GroupIds=[groups["blue"]]),
             {"AccessDeniedException", "UnrecognizedClientException"})

    red_arn = f"arn:aws:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/{groups['red']}"
    denied = _refusal(lambda: scoped.delete_ip_group(GroupId=groups["red"]))
    assert denied == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: workspaces:DeleteIpGroup on resource: "
        f"{red_arn} because no identity-based policy allows the workspaces:DeleteIpGroup action",
    ), f"DeleteIpGroup on the red group should be refused by the tag condition; got {denied!r}"
    assert _ids(ws, groups["red"]) == [groups["red"]], "a refused DeleteIpGroup must keep the group"

    scoped.delete_ip_group(GroupId=groups["blue"])
    gone = _ids(ws, groups["blue"])
    assert gone == [], f"the blue group should be gone after its delete; listed {gone!r}"

    ws.create_tags(ResourceId=groups["red"], Tags=[{"Key": _OWNER, "Value": "blue"}])
    retagged = {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=groups["red"])["TagList"]}
    assert retagged.get(_OWNER) == "blue", f"the retag should read back blue; got {retagged!r}"
    # The authorizer may read the previous tag value for a short while after CreateTags.
    _settled(ctx, lambda: scoped.delete_ip_group(GroupId=groups["red"]), {"AccessDeniedException"})
    left = _ids(ws, groups["red"])
    assert left == [], f"the retagged group should be gone after its delete; listed {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

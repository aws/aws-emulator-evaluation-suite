"""delete-tags-grant-on-one-ip-group-arn-other-group-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-grant-on-one-ip-group-arn-other-group-denied"
GROUP = "authorization"
SERVICES = ["iam", "sts", "workspaces"]

_LABEL = "sim2real-label"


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


def _labels(ws, group_id: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=group_id)["TagList"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed workspaces:DeleteTags on one IP group's ARN removes that group's tag and is
    refused (AccessDeniedException) on a second group, whose tag stays; the same session narrowed
    to Resource "*" then removes the second group's tag too.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_workspaces.html
    Reference: https://docs.aws.amazon.com/workspaces/latest/adminguide/workspaces-access-control.html
    """
    ws = ctx.client("workspaces")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    groups = {}
    for which in ("granted", "other"):
        name = ctx.unique_name(f"sim2real-dtag-{which}-")
        gid = ws.create_ip_group(
            GroupName=name, GroupDesc="sim2real tag scoping",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _LABEL, "Value": which}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ws.delete_ip_group(GroupId=g),
                                 "ResourceNotFoundException"))
        assert gid.startswith("wsipg-"), f"CreateIpGroup returned an id of unexpected form {gid!r}"
        groups[which] = gid
    granted_arn = f"arn:aws:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/{groups['granted']}"
    other_arn = f"arn:aws:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/{groups['other']}"

    role = ctx.unique_name("sim2real-dtag-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tagging", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "workspaces:DescribeTags", "Resource": "*"},
            {"Effect": "Allow", "Action": "workspaces:DeleteTags", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="tagging"), "NoSuchEntity"))

    def session(name: str, delete_resource: str):
        """A WorkSpaces client for a session whose DeleteTags grant names ``delete_resource``."""
        narrowed = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "workspaces:DescribeTags", "Resource": "*"},
            {"Effect": "Allow", "Action": "workspaces:DeleteTags", "Resource": delete_resource}]}
        out = _settled(ctx, lambda: sts.assume_role(
            RoleArn=role_arn, RoleSessionName=name, Policy=json.dumps(narrowed),
            DurationSeconds=900), {"AccessDenied"})
        c = out["Credentials"]
        client = ctx.client("workspaces", creds={
            "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]})
        # The role's policy is visible to WorkSpaces once DescribeTags is answered.
        _settled(ctx, lambda: client.describe_tags(ResourceId=groups["granted"]),
                 {"AccessDeniedException", "UnrecognizedClientException"})
        return client, out["AssumedRoleUser"]["Arn"]

    scoped, scoped_arn = session("scoped-to-one-arn", granted_arn)
    assert scoped_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/scoped-to-one-arn", (
        f"the session ARN has an unexpected form ending {scoped_arn.rsplit('/', 1)[-1]!r}")

    scoped.delete_tags(ResourceId=groups["granted"], TagKeys=[_LABEL])
    left = _labels(ws, groups["granted"])
    assert _LABEL not in left and left.get("sim2real") == CHECK, (
        f"DeleteTags on the granted ARN should remove only {_LABEL}; tags now {sorted(left)!r}")

    denied = _refusal(lambda: scoped.delete_tags(ResourceId=groups["other"], TagKeys=[_LABEL]))
    assert denied == (
        "AccessDeniedException",
        f"User: {scoped_arn} is not authorized to perform: workspaces:DeleteTags on resource: "
        f"{other_arn} because no session policy allows the workspaces:DeleteTags action",
    ), f"DeleteTags outside the granted ARN should be refused by the session policy; got {denied!r}"
    kept = _labels(ws, groups["other"])
    assert kept.get(_LABEL) == "other", (
        f"a refused DeleteTags must leave the tag in place; the other group now has {kept!r}")

    wide, _ = session("any-resource", "*")
    wide.delete_tags(ResourceId=groups["other"], TagKeys=[_LABEL])
    after = _labels(ws, groups["other"])
    assert _LABEL not in after and after.get("sim2real") == CHECK, (
        f"DeleteTags under Resource '*' should remove {_LABEL}; tags now {sorted(after)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

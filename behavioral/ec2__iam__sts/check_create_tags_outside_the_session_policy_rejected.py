"""create-tags-outside-the-session-policy-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-outside-the-session-policy-rejected"
GROUP = "authorization"
SERVICES = ["ec2", "iam", "sts"]

_SESSION = "sim2real-sesspol"
_DETAIL_SEP = " Go to "
#: What follows the fixed sentence: the per-request authorization id, and sometimes an encoded copy.
_DETAIL_TAIL = re.compile(
    r"(\S+/authorization-details/([0-9a-z]+)) for complete details, or call the "
    r"GetRequestAuthorizationDetails API with the following authorization id: ([0-9a-z]+)\."
    r"( Encoded authorization failure message: [A-Za-z0-9_-]+)?")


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


def _refused(fn) -> tuple[str, str]:
    """(code, fixed sentence) of the refusal ``fn`` raises; its per-request tail is shape-checked."""
    try:
        got = fn()
    except ClientError as exc:
        msg = exc.response["Error"].get("Message", "")
        head, sep, tail = msg.partition(_DETAIL_SEP)
        found = _DETAIL_TAIL.fullmatch(tail)
        assert sep and found and found.group(2) == found.group(3), (
            f"the refusal does not end with its authorization-details pointer: {msg!r}")
        return exc.response["Error"]["Code"], head
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until_allowed(fn, what: str, budget_s: float = 150.0):
    """``fn()``'s result once IAM enforces the new grant; UnauthorizedOperation until then."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            # A fresh inline policy or tag takes some seconds to be enforced.
            if exc.response["Error"]["Code"] != "UnauthorizedOperation":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"{what} was still refused after {budget_s}s: {exc}") from exc
            time.sleep(2.0)


def _vpc(ctx, ec2, cidr: str, marker: list) -> str:
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marker}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    return vpc_id


def _group(ctx, ec2, vpc_id: str, marker: list, extra: list) -> str:
    """A security group the unrestricted caller creates in ``vpc_id`` with ``extra`` tags."""
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg"), Description="sim2real authorization subject",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group",
                                          "Tags": marker + extra}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned id {group_id!r}"
    return group_id


def _role(ctx, iam, prefix: str, grant: dict, marker: list) -> tuple[str, str]:
    """(name, arn) of a role this account may assume, holding ``grant`` inline."""
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="grant"), "NoSuchEntity"))
    return role, arn


def _session_ec2(ctx, role_arn: str, session: str = _SESSION, policy: dict | None = None):
    """An EC2 client signed as a fresh session of ``role_arn``, retried while the role propagates."""
    sts = ctx.client("sts")
    extra = {"Policy": json.dumps(policy)} if policy else {}
    delay = 2.0
    for attempt in range(10):
        try:
            cred = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, **extra)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 15.0)
    return ctx.client("ec2", creds={
        "aws_access_key_id": cred["AccessKeyId"],
        "aws_secret_access_key": cred["SecretAccessKey"],
        "aws_session_token": cred["SessionToken"],
    })


def _tags_of(ec2, group_id: str) -> dict:
    found = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert len(found) == 1, f"describing {group_id!r} returned {len(found)} groups"
    return {t["Key"]: t["Value"] for t in found[0].get("Tags", [])}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session policy narrows a role allowed ec2:CreateTags: that session's CreateTags is refused
    as no session policy allowing it, and its allowed DeleteTags is refused as the role's gap.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = _vpc(ctx, ec2, "10.65.0.0/16", marker)
    group_id = _group(ctx, ec2, vpc_id, marker, [])
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "ec2:CreateTags", "Resource": "*"}]}
    role, role_arn = _role(ctx, iam, "sim2real-xsvc-sesspol", grant, marker)
    full = _session_ec2(ctx, role_arn, "sim2real-full")
    narrow = _session_ec2(ctx, role_arn, "sim2real-narrow", policy={
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ec2:DeleteTags", "Resource": "*"}]})

    _until_allowed(lambda: full.create_tags(
        Resources=[group_id], Tags=[{"Key": "writer", "Value": "full"}]), "the full session's tag")
    end = time.monotonic() + 60.0
    while _tags_of(ec2, group_id).get("writer") != "full":
        assert time.monotonic() < end, "the full session's tag never showed on the group"
        time.sleep(2.0)

    resource = f"arn:aws:ec2:{ctx.region}:{ctx.account}:security-group/{group_id}"
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/sim2real-narrow"
    got = _refused(lambda: narrow.create_tags(
        Resources=[group_id], Tags=[{"Key": "writer", "Value": "narrow"}]))
    want = ("UnauthorizedOperation",
            f"You are not authorized to perform this operation. User: {caller} is not "
            f"authorized to perform: ec2:CreateTags on resource: {resource} because no session "
            f"policy allows the ec2:CreateTags action.")
    assert got == want, f"CreateTags in the narrowed session: expected {want!r}, got {got!r}"

    got = _refused(lambda: narrow.delete_tags(Resources=[group_id], Tags=[{"Key": "writer"}]))
    want = ("UnauthorizedOperation",
            f"You are not authorized to perform this operation. User: {caller} is not "
            f"authorized to perform: ec2:DeleteTags on resource: {resource} because no "
            f"identity-based policy allows the ec2:DeleteTags action.")
    assert got == want, f"DeleteTags in the narrowed session: expected {want!r}, got {got!r}"

    final = _tags_of(ec2, group_id)
    assert final.get("writer") == "full", f"a refused call changed the group's tags: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

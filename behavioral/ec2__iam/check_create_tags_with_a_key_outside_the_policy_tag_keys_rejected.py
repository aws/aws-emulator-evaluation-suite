"""create-tags-with-a-key-outside-the-policy-tag-keys-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-with-a-key-outside-the-policy-tag-keys-rejected"
GROUP = "rejected"
SERVICES = ["ec2", "iam"]

_VPC_CIDR = "10.84.0.0/16"
_ALLOWED_KEY = "sim2real-team"
_OTHER_KEY = "sim2real-owner"
_POLICY = "sim2real-tag-keys"


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call carries; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(5.0, min(cap, left - 90.0))


def _session(ctx, sts, role_arn: str) -> dict:
    """Temporary credentials for the role, retried while a new role's trust is not yet visible."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _ in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-tagkeys")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"the role {role_arn!r} could not be assumed within 10 attempts")


def _tag_map(ec2, sg_id: str) -> dict:
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [sg_id]}])
    return {t["Key"]: t["Value"] for p in pages for t in p["Tags"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ec2:CreateTags grant conditioned on ForAllValues aws:TagKeys tags a security group with
    an allowed key, refuses a key outside the list, and refuses a request mixing both whole, so
    neither of its tags lands on the group.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/supported-iam-actions-tagging.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    mark = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": mark}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"unexpected VPC id {vpc_id!r}"
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-tagkeys-"), Description="sim2real tag keys",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": mark}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"unexpected security group id {sg_id!r}"

    role = ctx.unique_name("sim2real-xsvc-tagkeys-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=mark)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")
    partition = role_arn.split(":")[1]
    sg_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:security-group/{sg_id}"
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "ec2:CreateTags", "Resource": sg_arn,
        "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": [_ALLOWED_KEY]}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))

    creds = _session(ctx, sts, role_arn)
    tagger = ctx.client("ec2", creds=creds)
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]

    # The new grant reaches EC2 after a propagation delay that no read reports.
    deadline = time.monotonic() + _budget(ctx, 240.0)
    delay = 2.0
    for _ in range(25):
        try:
            tagger.create_tags(Resources=[sg_id], Tags=[{"Key": _ALLOWED_KEY, "Value": "blue"}])
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "UnauthorizedOperation"
                    or time.monotonic() > deadline):
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    else:
        raise AssertionError("the allowed tag key was never accepted within 25 attempts")

    seen: dict = {}
    end = time.monotonic() + _budget(ctx, 60.0)
    while seen.get(_ALLOWED_KEY) != "blue" and time.monotonic() < end:
        seen = _tag_map(ec2, sg_id)
        if seen.get(_ALLOWED_KEY) != "blue":
            time.sleep(2.0)
    assert seen.get(_ALLOWED_KEY) == "blue", f"the allowed tag never read back; tags {seen!r}"

    head = (f"You are not authorized to perform this operation. User: {caller} is not authorized "
            f"to perform: ec2:CreateTags on resource: {sg_arn} because no identity-based policy "
            f"allows the ec2:CreateTags action. Go to ")
    lone = _refusal(lambda: tagger.create_tags(
        Resources=[sg_id], Tags=[{"Key": _OTHER_KEY, "Value": "x"}]))
    mixed = _refusal(lambda: tagger.create_tags(Resources=[sg_id], Tags=[
        {"Key": _ALLOWED_KEY, "Value": "green"}, {"Key": _OTHER_KEY, "Value": "y"}]))
    for label, (code, msg) in (("an unlisted key", lone), ("an allowed and an unlisted key", mixed)):
        assert code == "UnauthorizedOperation", f"tagging with {label} answered {code!r}: {msg!r}"
        # A per-request authorization link and id follow, then an encoded failure blob.
        front, sep, blob = msg.partition(". Encoded authorization failure message: ")
        auth_id = front.rsplit(" ", 1)[-1]
        assert sep and re.fullmatch(r"[\w-]+", blob) and re.fullmatch(r"[a-z0-9]{8,64}", auth_id), (
            f"tagging with {label}: the denial lacks an authorization id or encoded blob: {msg!r}")
        tail = (" for complete details, or call the GetRequestAuthorizationDetails API with the "
                f"following authorization id: {auth_id}. Encoded authorization failure message: "
                f"{blob}")
        assert msg.startswith(head) and msg.endswith(tail), (
            f"tagging with {label} was denied with {msg!r}, expected {head!r} ... {tail!r}")

    after = _tag_map(ec2, sg_id)
    assert after == {"sim2real": CHECK, _ALLOWED_KEY: "blue"}, (
        f"after the refused requests the group's tags are {after!r}; neither refused tag may land")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

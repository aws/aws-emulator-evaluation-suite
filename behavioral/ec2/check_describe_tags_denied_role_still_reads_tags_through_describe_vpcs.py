"""describe-tags-denied-role-still-reads-tags-through-describe-vpcs."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-denied-role-still-reads-tags-through-describe-vpcs"
GROUP = "auth"
SERVICES = ["ec2"]

_SESSION = "sim2real-tagread"
_DETAILS = (r"\S+/authorization-details/(\w+) for complete details, or call the "
            r"GetRequestAuthorizationDetails API with the following authorization id: (\w+)")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _policy(deny_describe_tags: bool) -> str:
    statements = [{"Effect": "Allow", "Action": ["ec2:DescribeVpcs", "ec2:DescribeTags"],
                   "Resource": "*"}]
    if deny_describe_tags:
        statements.append({"Effect": "Deny", "Action": "ec2:DescribeTags", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _until(probe, done, what: str, budget_s: float):
    """Call ``probe`` until ``done(result)``; IAM changes surface after a delay with no signal."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        result = probe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _outcome(fn):
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _tag_pairs(tag_list) -> set:
    return {(t["Key"], t["Value"]) for t in tag_list}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A principal explicitly denied ec2:DescribeTags is refused that call, yet DescribeVpcs still
    returns the VPC's tag keys and values; lifting the deny re-admits the identical DescribeTags.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_Tags.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(30.0, min(240.0, left / 4))

    name = ctx.unique_name("sim2real-tagread-")
    tag_value = ctx.unique_name("v-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name},
            {"Key": "probe-key", "Value": tag_value}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}, expected a vpc- id"
    want = {("sim2real", CHECK), ("Name", name), ("probe-key", tag_value)}

    # Positive control: the creating principal reads the tags through DescribeTags.
    own = _until(
        lambda: ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [vpc_id]}])["Tags"],
        lambda t: _tag_pairs(t) == want, "DescribeTags listing the VPC's three tags", budget)
    assert {t["ResourceType"] for t in own} == {"vpc"}, f"resource types were {own!r}"

    role = ctx.unique_name("sim2real-tagread-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tag-read", PolicyDocument=_policy(True))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="tag-read"), "NoSuchEntity"))

    sts = ctx.client("sts")
    got = _until(lambda: _outcome(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=_SESSION)), lambda r: r[0] == "ok",
        "AssumeRole of the new role", budget)
    cred = got[1]["Credentials"]
    as_role = ctx.client("ec2", creds={"aws_access_key_id": cred["AccessKeyId"],
                                       "aws_secret_access_key": cred["SecretAccessKey"],
                                       "aws_session_token": cred["SessionToken"]})

    # The allowed DescribeVpcs carries the same tags DescribeTags is denied.
    seen = _until(lambda: _outcome(lambda: as_role.describe_vpcs(VpcIds=[vpc_id])),
                  lambda r: r[0] == "ok", "the role's DescribeVpcs being admitted", budget)
    vpcs = seen[1]["Vpcs"]
    assert [v["VpcId"] for v in vpcs] == [vpc_id], f"DescribeVpcs as the role returned {vpcs!r}"
    assert _tag_pairs(vpcs[0]["Tags"]) == want, (
        f"DescribeVpcs as the role returned tags {vpcs[0].get('Tags')!r}, expected {sorted(want)!r}")
    by_tag = as_role.describe_vpcs(
        Filters=[{"Name": "tag:probe-key", "Values": [tag_value]}])["Vpcs"]
    assert [v["VpcId"] for v in by_tag] == [vpc_id], (
        f"a tag filter as the role matched {[v['VpcId'] for v in by_tag]!r}, expected only the VPC")

    assumed = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    expected = (
        "UnauthorizedOperation",
        f"You are not authorized to perform this operation. User: {assumed} is not authorized "
        f"to perform: ec2:DescribeTags with an explicit deny in an identity-based policy",
    )
    code, message = _refusal(lambda: as_role.describe_tags(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}]))
    # The message ends with a per-request authorization id; the sentence before it is exact.
    head, sep, tail = message.partition(". Go to ")
    assert (code, head) == expected, (
        f"DescribeTags as the denied role: expected {expected!r}, got {(code, message)!r}")
    ids = re.fullmatch(_DETAILS, tail)
    assert sep and ids and ids.group(1) == ids.group(2), (
        f"the refusal's authorization-details suffix was {sep + tail!r}")

    # Restore: lifting only the deny re-admits the identical DescribeTags call.
    iam.put_role_policy(RoleName=role, PolicyName="tag-read", PolicyDocument=_policy(False))
    after = _until(lambda: _outcome(lambda: as_role.describe_tags(
        Filters=[{"Name": "resource-id", "Values": [vpc_id]}])), lambda r: r[0] == "ok",
        "DescribeTags admitted once the deny is lifted", budget)
    assert _tag_pairs(after[1]["Tags"]) == want, (
        f"DescribeTags after the deny was lifted returned {after[1]['Tags']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""spot-request-tag-condition-denies-a-mismatched-tag-but-not-an-untagged-request-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-request-tag-condition-denies-a-mismatched-tag-but-not-an-untagged-request-rejected"
GROUP = "overly-permissive"
SERVICES = ["ec2", "iam"]

_KIND = "t3.micro"
_INLINE = "spot-request-tag-condition"
_DRY = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_DENIED = "UnauthorizedOperation"
_BLOB = ". Encoded authorization failure message: "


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


def _answer(fn) -> tuple[str, str]:
    """(code, message) of the refusal a dry run always ends in; a plain success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun request returned without an error: {result!r}")


def _amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no available Amazon-owned AL2023 x86_64 image was listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for(ec2, net, kind: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [kind]}])["InstanceTypeOfferings"]}
    usable = [z for z in net.availability_zones if z in offered]
    assert usable, f"no zone of the run network {net.availability_zones!r} offers {kind!r}"
    return net.subnets[usable[0]]


def _policy(region: str, account: str) -> str:
    """Launch rights on every RunInstances resource; the Spot request only when tagged team=blue."""
    own = f"arn:aws:ec2:{region}:{account}"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:RunInstances",
             "Resource": [f"{own}:instance/*", f"{own}:volume/*", f"{own}:network-interface/*",
                          f"{own}:subnet/*", f"{own}:security-group/*",
                          f"arn:aws:ec2:{region}::image/*"]},
            {"Effect": "Allow", "Action": "ec2:RunInstances",
             "Resource": f"{own}:spot-instances-request/*",
             "Condition": {"StringEquals": {"aws:RequestTag/team": "blue"}}},
            {"Effect": "Allow", "Action": "ec2:CreateTags", "Resource": f"{own}:*/*",
             "Condition": {"StringEquals": {"ec2:CreateAction": "RunInstances"}}},
        ],
    })


def _assume(sts, role_arn: str, session: str) -> dict:
    """Credentials of the new role; a role IAM has not propagated yet answers AccessDenied."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Spot RunInstances that tags no spot-instances-request skips that resource's tag condition
    and is authorized; tagging it with a value the condition refuses is UnauthorizedOperation.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ExamplePolicies_EC2.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ami = _amazon_linux(ec2)
    subnet = _subnet_for(ec2, ctx.network(), _KIND)
    role = ctx.unique_name("sim2real-spottag-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "spot-request-tag-condition"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName=_INLINE,
                        PolicyDocument=_policy(ctx.region, ctx.account))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_INLINE),
                             "NoSuchEntity"))

    creds = _assume(sts, role_arn, "spot-tag")
    signed = {"aws_access_key_id": creds["AccessKeyId"],
              "aws_secret_access_key": creds["SecretAccessKey"],
              "aws_session_token": creds["SessionToken"]}
    launcher = ctx.client("ec2", creds=signed)
    session_arn = ctx.client("sts", creds=signed).get_caller_identity()["Arn"]
    assert session_arn.endswith(f":assumed-role/{role}/spot-tag"), (
        f"the launcher signs as {session_arn!r}, not as a session of the new role")

    def spot(team: str | None) -> tuple[str, str]:
        extra = {} if team is None else {"TagSpecifications": [{
            "ResourceType": "spot-instances-request", "Tags": [{"Key": "team", "Value": team}]}]}
        return _answer(lambda: launcher.run_instances(
            DryRun=True, ImageId=ami, InstanceType=_KIND, SubnetId=subnet, MinCount=1, MaxCount=1,
            InstanceMarketOptions={"MarketType": "spot",
                                   "SpotOptions": {"SpotInstanceType": "one-time"}},
            **extra))

    # Positive control: the tag value the condition allows. IAM reports no moment a new inline
    # policy takes effect, so the first authorized answer is waited for with a bounded retry.
    allowed = spot("blue")
    for attempt in range(10):
        if allowed[0] != _DENIED:
            break
        time.sleep(min(2 ** attempt, 15))
        allowed = spot("blue")
    assert allowed == _DRY, f"a Spot dry run tagging team=blue answered {allowed!r}, expected {_DRY!r}"

    untagged = spot(None)
    assert untagged == _DRY, (
        f"a Spot dry run tagging no spot-instances-request answered {untagged!r}, expected {_DRY!r}")

    code, message = spot("red")
    head, _, blob = message.partition(_BLOB)
    assert code == _DENIED, f"a Spot dry run tagging team=red answered {code!r} ({message!r})"
    assert re.fullmatch(r"[A-Za-z0-9_-]+", blob), f"no encoded failure message in {message!r}"
    expected = (
        f"You are not authorized to perform this operation. User: {session_arn} is not authorized "
        f"to perform: ec2:RunInstances on resource: "
        f"arn:aws:ec2:{ctx.region}:{ctx.account}:spot-instances-request/* because no "
        f"identity-based policy allows the ec2:RunInstances action")
    assert head == expected, f"the refused Spot dry run carried message {message!r}"

    again = spot("blue")
    assert again == _DRY, f"the team=blue dry run after the refusal answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

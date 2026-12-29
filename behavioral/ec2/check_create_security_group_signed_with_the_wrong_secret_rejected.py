"""create-security-group-signed-with-the-wrong-secret-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-security-group-signed-with-the-wrong-secret-rejected"
GROUP = "auth"
SERVICES = ["ec2"]

# AWS's published documentation example secret: never the secret of any issued key.
_WRONG_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
_SIG_CODE = "AuthFailure"
_SIG_MESSAGE = "AWS was not able to validate the provided access credentials"


def _answer(call):
    """The (code, message) a refused ``call`` carries; an accepted one fails the check."""
    try:
        resp = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the request was served: {resp!r}")


def _named_groups(ec2, vpc_id, name):
    found = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": [name]}]
    )["SecurityGroups"]
    return sorted(g["GroupId"] for g in found)


def _drop_named_groups(ec2, vpc_id, name):
    """Delete every group of this run's name in this run's VPC, an accepted refusal's too."""
    for group_id in _named_groups(ec2, vpc_id, name):
        try:
            ec2.delete_security_group(GroupId=group_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise


def _drop_vpc(ec2, vpc_id):
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The caller's own access key id signed with a wrong secret is refused with AuthFailure before
    DryRun is evaluated, and no security group appears, while the correctly signed twin is served.
    """
    ec2 = ctx.client("ec2")
    env = ctx.subprocess_env()
    key_id = env["AWS_ACCESS_KEY_ID"]
    assert key_id, "the run carries no access key id to sign with"
    forged = {"aws_access_key_id": key_id, "aws_secret_access_key": _WRONG_SECRET}
    if env.get("AWS_SESSION_TOKEN"):
        forged["aws_session_token"] = env["AWS_SESSION_TOKEN"]
    mis_signed = ctx.client("ec2", creds=forged)
    group_name = ctx.unique_name("sim2real-wrongsecret-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _drop_vpc(ec2, v))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"CreateVpc returned VpcId {vpc_id!r}, expected vpc- and 8 to 17 hex digits"
    )
    ec2.get_waiter("vpc_exists").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    def _create(client, dry_run):
        return client.create_security_group(
            GroupName=group_name, Description="sim2real wrong secret", VpcId=vpc_id,
            DryRun=dry_run,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )

    control = _answer(lambda: _create(ec2, True))
    assert control == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"a correctly signed DryRun CreateSecurityGroup answered {control!r}"
    )

    ctx.on_cleanup(lambda: _drop_named_groups(ec2, vpc_id, group_name))
    got = _answer(lambda: _create(mis_signed, True))
    assert got == (_SIG_CODE, _SIG_MESSAGE), (
        f"a DryRun signed with the wrong secret answered {got!r}, expected "
        f"{(_SIG_CODE, _SIG_MESSAGE)!r}"
    )
    real = _answer(lambda: _create(mis_signed, False))
    assert real == (_SIG_CODE, _SIG_MESSAGE), (
        f"CreateSecurityGroup signed with the wrong secret answered {real!r}, expected "
        f"{(_SIG_CODE, _SIG_MESSAGE)!r}"
    )

    made = _create(ec2, False)["GroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", made), (
        f"CreateSecurityGroup returned GroupId {made!r}, expected sg- and 8 to 17 hex digits"
    )
    ids = _named_groups(ec2, vpc_id, group_name)
    deadline = time.monotonic() + 60
    # a new group reaches DescribeSecurityGroups eventually, not at once
    while made not in ids and time.monotonic() < deadline:
        time.sleep(2)
        ids = _named_groups(ec2, vpc_id, group_name)
    assert ids == [made], (
        f"VPC holds {len(ids)} group(s) named for this run, expected only the correctly signed one"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

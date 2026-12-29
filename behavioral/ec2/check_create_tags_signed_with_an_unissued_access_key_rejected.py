"""create-tags-signed-with-an-unissued-access-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-signed-with-an-unissued-access-key-rejected"
GROUP = "auth"
SERVICES = ["ec2"]

# AWS's published documentation example key pair; AWS never issues it to any account.
_EXAMPLE_KEY = {
    "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
    "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}
_UNISSUED_CODE = "AuthFailure"
_UNISSUED_MESSAGE = "AWS was not able to validate the provided access credentials"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {got!r}")


def _gone_vpc(ec2, vpc_id):
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


def _vpc_tags(ec2, vpc_id):
    vpcs = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert len(vpcs) == 1, f"DescribeVpcs by id returned {len(vpcs)} VPCs, expected 1"
    return {t["Key"]: t["Value"] for t in vpcs[0].get("Tags", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A request signed with an access key AWS never issued is refused with AuthFailure and the tag
    it carried is never written, while the same CreateTags under the caller's own key lands.
    """
    ec2 = ctx.client("ec2")
    stranger = ctx.client("ec2", creds=dict(_EXAMPLE_KEY))
    label = ctx.unique_name("sim2real-unissued-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}],
        }],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _gone_vpc(ec2, v))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}, expected a vpc- id"

    ec2.get_waiter("vpc_exists").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    before = _vpc_tags(ec2, vpc_id)
    assert before.get("Name") == label, f"own VPC read back tags {before!r}, expected Name={label!r}"

    refused_tag = {"Key": "written-by", "Value": "unissued-key"}
    got = _refusal(lambda: stranger.create_tags(Resources=[vpc_id], Tags=[refused_tag]))
    assert got == (_UNISSUED_CODE, _UNISSUED_MESSAGE), (
        f"CreateTags under an unissued key answered {got!r}, "
        f"expected {(_UNISSUED_CODE, _UNISSUED_MESSAGE)!r}"
    )
    read = _refusal(lambda: stranger.describe_vpcs(VpcIds=[vpc_id]))
    assert read == (_UNISSUED_CODE, _UNISSUED_MESSAGE), (
        f"DescribeVpcs under an unissued key answered {read!r}, "
        f"expected {(_UNISSUED_CODE, _UNISSUED_MESSAGE)!r}"
    )

    # the caller's own CreateTags, sent after the refusal, bounds how long a write takes to show
    ec2.create_tags(Resources=[vpc_id], Tags=[{"Key": "admitted", "Value": label}])
    seen = _vpc_tags(ec2, vpc_id)
    deadline = time.monotonic() + 60
    while seen.get("admitted") != label and time.monotonic() < deadline:
        time.sleep(2)
        seen = _vpc_tags(ec2, vpc_id)
    assert seen.get("admitted") == label, (
        f"CreateTags under the caller's own key did not land: tags are {seen!r}"
    )
    assert "written-by" not in seen, (
        f"the refused CreateTags still wrote its tag: own VPC has {seen!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

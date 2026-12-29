"""describe-vpcs-sent-unsigned-rejected."""
from __future__ import annotations

import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-vpcs-sent-unsigned-rejected"
GROUP = "auth"
SERVICES = ["ec2"]

_UNSIGNED_CODE = "MissingParameter"
_UNSIGNED_MESSAGE = "The request must contain the parameter AWSAccessKeyId"


def _code_and_message(call):
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"an unsigned request was served: {out!r}")


def _remove_vpc(ec2, vpc_id):
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DescribeVpcs or DeleteVpc request carrying no signature is refused with
    MissingParameter; the VPC survives and the signed DeleteVpc then removes it.
    """
    ec2 = ctx.client("ec2")
    bare = ctx.client("ec2", config=Config(signature_version=UNSIGNED))

    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _remove_vpc(ec2, v))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"CreateVpc returned VpcId {vpc_id!r}, expected vpc- and 8 to 17 hex digits"
    )
    ec2.get_waiter("vpc_exists").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    signed = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert [v["VpcId"] for v in signed] == [vpc_id], (
        f"a signed DescribeVpcs of the new VPC returned {len(signed)} VPC(s), expected exactly it"
    )

    expected = (_UNSIGNED_CODE, _UNSIGNED_MESSAGE)
    read = _code_and_message(lambda: bare.describe_vpcs(VpcIds=[vpc_id]))
    assert read == expected, f"unsigned DescribeVpcs answered {read!r}, expected {expected!r}"
    delete = _code_and_message(lambda: bare.delete_vpc(VpcId=vpc_id))
    assert delete == expected, f"unsigned DeleteVpc answered {delete!r}, expected {expected!r}"

    still = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    assert [v["State"] for v in still] == ["available"], (
        f"after the unsigned DeleteVpc the VPC reads {still!r}, expected it still available"
    )

    ec2.delete_vpc(VpcId=vpc_id)
    deadline = time.monotonic() + 60
    # a deleted VPC can still list for a moment before the read reports it absent
    while ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Vpcs"]:
        if time.monotonic() > deadline:
            raise AssertionError("the VPC still lists 60 s after the signed DeleteVpc")
        time.sleep(2)
    gone = _code_and_message(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]))
    assert gone == ("InvalidVpcID.NotFound", f"The vpc ID '{vpc_id}' does not exist"), (
        f"a signed DescribeVpcs after the signed DeleteVpc answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

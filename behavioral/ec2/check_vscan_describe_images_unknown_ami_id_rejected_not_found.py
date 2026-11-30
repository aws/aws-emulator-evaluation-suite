"""vscan-describe-images-unknown-ami-id-rejected-not-found."""
from __future__ import annotations

import datetime
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-describe-images-unknown-ami-id-rejected-not-found"
GROUP = "ami-catalog"
SERVICES = ["ec2"]

_AL2_LATEST_PARAM = "/aws/service/ami-amazon-linux-latest/amzn2-ami-hvm-x86_64-gp2"
_UNKNOWN = "ami-12345678"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeImages with a well-formed but unknown AMI id is refused with InvalidAMIID.NotFound
    and its exact message, never an empty list or Malformed; a batch naming one real id and one
    unknown id is refused whole, not by silently dropping the unknown id."""
    ec2 = ctx.client("ec2")
    real = ctx.client("ssm").get_parameter(Name=_AL2_LATEST_PARAM)["Parameter"]["Value"]
    images = ec2.describe_images(ImageIds=[real])["Images"]
    assert [i["ImageId"] for i in images] == [real], (
        f"control: DescribeImages({real!r}) must return that image, got {images!r}"
    )
    for ids in ([_UNKNOWN], [real, _UNKNOWN]):
        code = None
        message = None
        try:
            got = ec2.describe_images(ImageIds=ids)["Images"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"]["Message"]
            got = None
        assert code == "InvalidAMIID.NotFound", (
            f"DescribeImages({ids!r}) must be refused with InvalidAMIID.NotFound, got {code!r} "
            f"(images {got!r})"
        )
        assert message == f"The image id '[{_UNKNOWN}]' does not exist", (
            f"DescribeImages({ids!r}) InvalidAMIID.NotFound message mismatch: {message!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

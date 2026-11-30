"""vscan-describe-images-rejects-a-malformed-ami-id."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-describe-images-rejects-a-malformed-ami-id"
GROUP = "ami-catalog"
SERVICES = ["ec2"]

_AL2_LATEST_PARAM = "/aws/service/ami-amazon-linux-latest/amzn2-ami-hvm-x86_64-gp2"
_MALFORMED = "ami-zz"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeImages refuses a non-hex-shaped AMI id with InvalidAMIID.Malformed and its exact
    message, both alone and in a batch alongside a real id — the real id does not get filtered
    through — while the same call on the real id alone returns exactly that image."""
    ec2 = ctx.client("ec2")
    real = ctx.client("ssm").get_parameter(Name=_AL2_LATEST_PARAM)["Parameter"]["Value"]
    images = ec2.describe_images(ImageIds=[real])["Images"]
    assert [i["ImageId"] for i in images] == [real], (
        f"control: DescribeImages({real!r}) must return that image, got {images!r}"
    )

    expected_message = f'Invalid id: "{_MALFORMED}"'
    for ids in ([_MALFORMED], [real, _MALFORMED]):
        error = None
        try:
            got = ec2.describe_images(ImageIds=ids)["Images"]
        except ClientError as exc:
            error = exc.response["Error"]
        else:
            raise AssertionError(f"DescribeImages({ids!r}) must be refused, but it returned {got!r}")
        assert (error["Code"], error["Message"]) == ("InvalidAMIID.Malformed", expected_message), (
            f"DescribeImages({ids!r}) must be refused with InvalidAMIID.Malformed and message "
            f"{expected_message!r}, got {error!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

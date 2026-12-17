"""copy-image-from-another-partition-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-from-another-partition-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

# A Region of the aws-cn partition: the subject of the refusal, never a Region this check uses.
_OTHER_PARTITION_REGION = "cn-north-1"
_ABSENT_AMI = "ami-1a2b3c4d"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _own_images(ec2, name: str) -> list:
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["self"], Filters=[{"Name": "name", "Values": [name]}])
    return [i["ImageId"] for page in pages for i in page["Images"]]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage refuses a source Region in another partition before it looks up the AMI, while the
    same request naming a Region of this partition reaches the AMI lookup; neither creates an image.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CopyImage.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-cpimg-")
    request = {"Name": name, "SourceImageId": _ABSENT_AMI,
               "TagSpecifications": [{"ResourceType": "image",
                                      "Tags": [{"Key": "sim2real", "Value": CHECK}]}]}

    # Legal neighbour: a source Region in this partition passes the Region check and fails only
    # on the AMI that does not exist.
    near = _refusal(lambda: ec2.copy_image(SourceRegion=ctx.region, **request))
    want_near = ("InvalidRequest", f"Source AMI {_ABSENT_AMI} not found in region {ctx.region}")
    assert near == want_near, f"same-partition source: expected {want_near!r}, got {near!r}"

    far = _refusal(lambda: ec2.copy_image(SourceRegion=_OTHER_PARTITION_REGION, **request))
    want_far = ("InvalidRegion", "Invalid source region.")
    assert far == want_far, f"another partition's source Region: expected {want_far!r}, got {far!r}"

    made = _own_images(ec2, name)
    assert made == [], f"the refused copies left image(s) named {name!r}: {made!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

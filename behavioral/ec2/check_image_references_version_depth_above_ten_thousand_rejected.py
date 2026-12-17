"""image-references-version-depth-above-ten-thousand-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-references-version-depth-above-ten-thousand-rejected"
GROUP = "image-references"
SERVICES = ["ec2"]

_MAX_DEPTH = 10000


def _image(ec2):
    """The newest Amazon-owned AL2023 x86_64 image."""
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "no Amazon-owned AL2023 x86_64 image is visible in this region"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; raises if the call goes through."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _depth(value):
    return [{
        "ResourceType": "ec2:LaunchTemplate",
        "ResourceTypeOptions": [{"OptionName": "version-depth", "OptionValues": [value]}],
    }]


def _template_ids(ec2, image, value):
    ids, token = set(), None
    while True:
        extra = {"NextToken": token} if token else {}
        page = ec2.describe_image_references(ImageIds=[image], ResourceTypes=_depth(value), **extra)
        ids.update(r["Arn"].rsplit("/", 1)[-1] for r in page["ImageReferences"]
                   if r.get("ResourceType") == "ec2:LaunchTemplate")
        token = page.get("NextToken")
        if not token:
            return ids


def _remove(ec2, lt_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=lt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch-template version-depth of 10000 is accepted and finds the template, while 10001,
    one past the documented maximum, is refused with InvalidParameterValue.
    """
    ec2 = ctx.client("ec2")
    image = _image(ec2)
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-imgref-bound-"),
        LaunchTemplateData={"ImageId": image},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _remove(ec2, lt_id))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), (
        f"launch template id {lt_id!r} is not of the lt- form"
    )

    stop = time.monotonic() + 120.0
    while True:
        at_limit = _template_ids(ec2, image, str(_MAX_DEPTH))
        if lt_id in at_limit or time.monotonic() > stop:
            break
        time.sleep(2)
    assert lt_id in at_limit, (
        f"version-depth {_MAX_DEPTH} did not report the template; saw {len(at_limit)} template(s)"
    )

    past = str(_MAX_DEPTH + 1)
    got = _refused(lambda: ec2.describe_image_references(ImageIds=[image], ResourceTypes=_depth(past)))
    assert got == (
        "InvalidParameterValue",
        "The value for 'version-depth' isn't valid. "
        f"It must be a single integer value between 1 and {_MAX_DEPTH:,}.",
    ), f"version-depth {past} answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

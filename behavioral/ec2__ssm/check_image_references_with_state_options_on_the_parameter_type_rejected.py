"""image-references-with-state-options-on-the-parameter-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-references-with-state-options-on-the-parameter-type-rejected"
GROUP = "image-references"
SERVICES = ["ec2", "ssm"]

_LATEST_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_EXPECTED_CODE = "InvalidParameterValue"
_EXPECTED_MESSAGE = "Invalid ResourceType options for 'ssm:Parameter'."


def _drop(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of a refused call; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted and answered {answer!r}")


def _arns(ec2, image_id: str, resource_type: dict) -> list:
    """The reference ARNs one DescribeImageReferences request reports, across pages."""
    found: list = []
    kwargs = {"ImageIds": [image_id], "ResourceTypes": [resource_type]}
    while True:
        page = ec2.describe_image_references(**kwargs)
        found.extend(r["Arn"] for r in page["ImageReferences"])
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A state-name ResourceTypeOption on the ssm:Parameter resource type is refused with
    InvalidParameterValue, while the same request without it lists the image-typed parameter.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImageReferences.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    image_id = ssm.get_parameter(Name=_LATEST_AL2023)["Parameter"]["Value"]
    name = "/" + ctx.unique_name("sim2real-xsvc-amiopt-")
    ssm.put_parameter(Name=name, Value=image_id, Type="String", DataType="aws:ec2:image",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    plain_type = {"ResourceType": "ssm:Parameter"}
    with_state = {"ResourceType": "ssm:Parameter",
                  "ResourceTypeOptions": [{"OptionName": "state-name", "OptionValues": ["running"]}]}

    deadline = time.monotonic() + 180
    arn = None
    while arn is None:
        try:
            arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    listed: list = []
    while arn not in listed:
        if time.monotonic() > deadline:
            raise AssertionError(f"the parameter never appeared as a reference; saw {len(listed)}")
        time.sleep(2)
        listed = _arns(ec2, image_id, plain_type)

    got = _refused(lambda: ec2.describe_image_references(ImageIds=[image_id], ResourceTypes=[with_state]))
    assert got == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"a state-name option on ssm:Parameter answered {got!r}, expected "
        f"{(_EXPECTED_CODE, _EXPECTED_MESSAGE)!r}")

    again = _arns(ec2, image_id, plain_type)
    assert arn in again, "the request without options stopped listing the parameter after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

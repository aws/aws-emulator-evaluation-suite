"""create-launch-template-with-non-base64-user-data-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-launch-template-with-non-base64-user-data-rejected"
GROUP = "launch-template"
SERVICES = ["ec2"]

_SCRIPT = "#!/bin/sh\necho launch-template-user-data > /tmp/marker\n"


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_template(ec2, name):
    try:
        ec2.delete_launch_template(LaunchTemplateName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
            raise


def _create(ec2, name, user_data, label):
    return ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"InstanceType": "t3.micro", "UserData": user_data},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateLaunchTemplate refuses UserData that is not base64 text and creates no template; the same
    script base64-encoded is accepted under that name and read back byte for byte.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ltud-")
    ctx.on_cleanup(lambda n=name: _drop_template(ec2, n))

    code, message = _refusal(lambda: _create(ec2, name, _SCRIPT, CHECK))
    assert (code, message) == ("InvalidUserData.Malformed", "Invalid BASE64 encoding of user data."), (
        f"raw script as UserData answered {(code, message)!r}"
    )

    code, message = _refusal(lambda: ec2.describe_launch_templates(LaunchTemplateNames=[name]))
    assert (code, message) == (
        "InvalidLaunchTemplateName.NotFoundException",
        "At least one of the launch templates specified in the request does not exist.",
    ), f"after the refused create, reading {name!r} answered {(code, message)!r}"

    encoded = base64.b64encode(_SCRIPT.encode()).decode()
    made = _create(ec2, name, encoded, CHECK)["LaunchTemplate"]
    template_id = made["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"LaunchTemplateId {template_id!r} is not of the form lt-<17 hex>"
    )

    versions = ec2.describe_launch_template_versions(LaunchTemplateId=template_id, Versions=["$Latest"])[
        "LaunchTemplateVersions"
    ]
    assert [v["VersionNumber"] for v in versions] == [1], (
        f"the template holds versions {[v.get('VersionNumber') for v in versions]!r}, expected only 1"
    )
    stored = versions[0]["LaunchTemplateData"]["UserData"]
    assert base64.b64decode(stored).decode() == _SCRIPT, (
        f"stored UserData decodes to {base64.b64decode(stored)!r}, expected the script sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

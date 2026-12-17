"""update-provisioning-template-absent-default-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-provisioning-template-absent-default-version-rejected"
GROUP = "validation"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _body(thing_prefix: str) -> str:
    """A fleet provisioning template whose thing name carries ``thing_prefix``."""
    return json.dumps(
        {
            "Parameters": {
                "Serial": {"Type": "String"},
                "AWS::IoT::Certificate::Id": {"Type": "String"},
            },
            "Resources": {
                "device": {
                    "Type": "AWS::IoT::Thing",
                    "Properties": {
                        "ThingName": {"Fn::Join": ["", [thing_prefix, {"Ref": "Serial"}]]}
                    },
                },
                "cert": {
                    "Type": "AWS::IoT::Certificate",
                    "Properties": {
                        "CertificateId": {"Ref": "AWS::IoT::Certificate::Id"},
                        "Status": "ACTIVE",
                    },
                },
            },
        }
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProvisioningTemplate refuses a defaultVersionId the template does not have and keeps
    its default; once that version exists the identical update moves the default to it.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-ptdef-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-ptdef-")
    for attempt in range(8):
        try:
            created = iot.create_provisioning_template(
                templateName=name,
                templateBody=_body("first-"),
                enabled=False,
                provisioningRoleArn=role_arn,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidRequestException" and "role" in err["Message"].lower()
            if not retryable or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(
        _teardown(
            lambda: iot.delete_provisioning_template(templateName=name),
            "ResourceNotFoundException",
        )
    )
    first = created["defaultVersionId"]
    assert first == 1, f"a new template's default version was {first!r}"
    absent = first + 1

    got = _refusal(
        lambda: iot.update_provisioning_template(templateName=name, defaultVersionId=absent)
    )
    assert got == (
        "InvalidRequestException",
        f"Unable to set version {absent} as the default, version does not exist",
    ), (
        f"naming a default version the template lacks was answered with {got!r}"
    )
    held = iot.describe_provisioning_template(templateName=name)
    assert held["defaultVersionId"] == first, (
        f"after the refused update the default version is {held['defaultVersionId']!r}"
    )
    assert json.loads(held["templateBody"]) == json.loads(_body("first-")), (
        "after the refused update the default body is not the first version's"
    )

    made = iot.create_provisioning_template_version(
        templateName=name, templateBody=_body("second-"), setAsDefault=False
    )
    assert made["versionId"] == absent, f"the second version got id {made['versionId']!r}"

    iot.update_provisioning_template(templateName=name, defaultVersionId=absent)
    moved = iot.describe_provisioning_template(templateName=name)
    assert moved["defaultVersionId"] == absent, (
        f"after the update the default version is {moved['defaultVersionId']!r}, expected {absent}"
    )
    assert json.loads(moved["templateBody"]) == json.loads(_body("second-")), (
        "after the update the template body is not the second version's"
    )
    versions = iot.list_provisioning_template_versions(templateName=name)["versions"]
    defaults = sorted(v["versionId"] for v in versions if v["isDefaultVersion"])
    assert defaults == [absent], f"versions marked default after the update: {defaults!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

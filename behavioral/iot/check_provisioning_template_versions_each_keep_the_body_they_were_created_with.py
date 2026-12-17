"""provisioning-template-versions-each-keep-the-body-they-were-created-with."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provisioning-template-versions-each-keep-the-body-they-were-created-with"
GROUP = "provisioning-templates"
SERVICES = ["iot"]


def _body(*params):
    """A fleet-provisioning template: one thing carrying ``params`` as attributes, and its certificate."""
    return json.dumps({
        "Parameters": {p: {"Type": "String"} for p in ("SerialNumber",) + params},
        "Resources": {
            "device": {
                "Type": "AWS::IoT::Thing",
                "Properties": {
                    "ThingName": {"Ref": "SerialNumber"},
                    "AttributePayload": {p: {"Ref": p} for p in params},
                },
            },
            "cert": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE"},
            },
        },
    }, sort_keys=True)


def _positive_int(value):
    """True for an int version id above zero (a bool is not one)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _gone_ok(undo, code):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return run_undo


def _create_template(iot, name, body, role_arn):
    """CreateProvisioningTemplate, retrying while a new role is not yet assumable by IoT."""
    for attempt in range(8):
        try:
            return iot.create_provisioning_template(
                templateName=name, templateBody=body, provisioningRoleArn=role_arn, enabled=False,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeProvisioningTemplateVersion returns, for every version, the templateBody that
    version was created with, and only the version created with setAsDefault=true is default."""
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-provver-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{re.escape(role_name)}", role["Arn"]), (
        f"CreateRole returned Arn {role['Arn']!r} for role {role_name!r}"
    )

    name = ctx.unique_name("sim2real-pv-")
    created = _create_template(iot, name, _body(), role["Arn"])
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_provisioning_template(templateName=name),
                            "ResourceNotFoundException"))
    first_version = created["defaultVersionId"]
    assert _positive_int(first_version), f"CreateProvisioningTemplate defaultVersionId is {first_version!r}"
    bodies = {first_version: _body()}

    second = iot.create_provisioning_template_version(templateName=name, templateBody=_body("Site"))
    assert _positive_int(second["versionId"]) and second["versionId"] > first_version, (
        f"the second version id {second['versionId']!r} is not a positive int after {first_version!r}"
    )
    bodies[second["versionId"]] = _body("Site")
    assert second["isDefaultVersion"] is False, f"a version created without setAsDefault is default: {second!r}"
    third = iot.create_provisioning_template_version(
        templateName=name, templateBody=_body("Site", "Rack"), setAsDefault=True
    )
    assert _positive_int(third["versionId"]) and third["versionId"] > second["versionId"], (
        f"the third version id {third['versionId']!r} is not a positive int after {second['versionId']!r}"
    )
    bodies[third["versionId"]] = _body("Site", "Rack")
    assert third["isDefaultVersion"] is True, f"a version created with setAsDefault=true is not default: {third!r}"
    assert len(bodies) == 3, f"version ids were not distinct: {sorted(bodies)!r}"

    for version, body in bodies.items():
        read = iot.describe_provisioning_template_version(templateName=name, versionId=version)
        assert read["versionId"] == version, f"asked for version {version}, read {read['versionId']!r}"
        assert read["templateBody"] == body, (
            f"version {version} body reads {read['templateBody']!r}, it was created with {body!r}"
        )
        want_default = version == third["versionId"]
        assert read["isDefaultVersion"] is want_default, (
            f"version {version} isDefaultVersion={read['isDefaultVersion']!r}, expected {want_default}"
        )

    template = iot.describe_provisioning_template(templateName=name)
    assert template["defaultVersionId"] == third["versionId"], (
        f"the template's defaultVersionId is {template['defaultVersionId']!r}, expected {third['versionId']!r}"
    )
    assert template["templateBody"] == bodies[third["versionId"]], (
        f"DescribeProvisioningTemplate templateBody is {template['templateBody']!r}, expected the default "
        f"version's body {bodies[third['versionId']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

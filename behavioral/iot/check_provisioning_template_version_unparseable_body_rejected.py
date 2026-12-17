"""provisioning-template-version-unparseable-body-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provisioning-template-version-unparseable-body-rejected"
GROUP = "validation"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _template(serial_param: str) -> str:
    """A valid fleet provisioning template naming its thing after one parameter."""
    return json.dumps({
        "Parameters": {
            serial_param: {"Type": "String"},
            "AWS::IoT::Certificate::Id": {"Type": "String"},
        },
        "Resources": {
            "unit": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": {"Ref": serial_param}}},
            "credential": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE"},
            },
        },
    })


def _role(ctx, iam) -> str:
    """A role IoT can assume to create things and activate certificates in this account."""
    name = ctx.unique_name("sim2real-ptbad-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iot:CreateThing", "iot:DescribeThing", "iot:AttachThingPrincipal",
                       "iot:DescribeCertificate", "iot:UpdateCertificate"],
            "Resource": [f"{base}:thing/*", f"{base}:cert/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="register", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="register"),
                             "NoSuchEntity"))
    return arn


def _make_template(iot, name: str, role_arn: str) -> None:
    """CreateProvisioningTemplate, retried while IoT cannot yet assume the new role."""
    delay = 1.0
    for attempt in range(10):
        try:
            iot.create_provisioning_template(
                templateName=name, templateBody=_template("Serial"), provisioningRoleArn=role_arn,
                enabled=False, tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)


def _remove(iot, name: str) -> None:
    """Delete every non-default version, then the template itself."""
    for v in iot.list_provisioning_template_versions(templateName=name)["versions"]:
        if not v["isDefaultVersion"]:
            iot.delete_provisioning_template_version(templateName=name, versionId=v["versionId"])
    iot.delete_provisioning_template(templateName=name)


def _version_ids(iot, name: str) -> list[int]:
    out: list[int] = []
    token = None
    for _ in range(50):
        req = {"templateName": name}
        if token:
            req["nextToken"] = token
        page = iot.list_provisioning_template_versions(**req)
        out.extend(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return sorted(out)
    raise AssertionError("ListProvisioningTemplateVersions kept returning a nextToken")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A new template version whose body is not JSON is refused and adds no version or default change,
    while the same call with a valid body then creates the next version.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _role(ctx, iam)
    name = ctx.unique_name("sim2real-ptbad-")

    _make_template(iot, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: _remove(iot, name), "ResourceNotFoundException"))
    before = _version_ids(iot, name)
    assert len(before) == 1, f"a new template should hold one version, got {before!r}"

    broken = _template("Serial")[:-1]
    got = _refusal(lambda: iot.create_provisioning_template_version(
        templateName=name, templateBody=broken, setAsDefault=True))
    assert got == ("InvalidRequestException", "The template body is invalid"), (
        f"an unparseable version body gave {got!r}"
    )
    assert _version_ids(iot, name) == before, (
        f"the refused version changed the version list to {_version_ids(iot, name)!r}"
    )
    still = iot.describe_provisioning_template(templateName=name)["defaultVersionId"]
    assert still == before[0], f"the refused version moved the default to {still!r}"

    made = iot.create_provisioning_template_version(
        templateName=name, templateBody=_template("Serial"), setAsDefault=True)
    after = _version_ids(iot, name)
    assert after == sorted(before + [made["versionId"]]), (
        f"the valid version left the list as {after!r}"
    )
    default = iot.describe_provisioning_template(templateName=name)["defaultVersionId"]
    assert default == made["versionId"], (
        f"default is {default!r} after the valid version {made['versionId']!r} was set as default"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

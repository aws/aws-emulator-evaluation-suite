"""list-provisioning-template-versions-agree-with-describe-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-provisioning-template-versions-agree-with-describe-version"
GROUP = "relation"
SERVICES = ["iot"]

_SHARED = ("versionId", "creationDate", "isDefaultVersion")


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


def _body(thing_prefix: str) -> str:
    """A fleet provisioning template that registers one thing and activates its certificate."""
    return json.dumps({
        "Parameters": {
            "DeviceSerial": {"Type": "String"},
            "AWS::IoT::Certificate::Id": {"Type": "String"},
        },
        "Resources": {
            "device": {
                "Type": "AWS::IoT::Thing",
                "Properties": {"ThingName": {"Fn::Join": ["", [thing_prefix, {"Ref": "DeviceSerial"}]]}},
            },
            "cert": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE"},
            },
        },
    })


def _provisioning_role(ctx, iam) -> str:
    """A role IoT assumes to register things and certificates in this account only."""
    name = ctx.unique_name("sim2real-ptv-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    scope = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iot:CreateThing", "iot:DescribeThing", "iot:AttachThingPrincipal",
                       "iot:DescribeCertificate", "iot:UpdateCertificate"],
            "Resource": [f"{scope}:thing/*", f"{scope}:cert/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="provision", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="provision"),
                             "NoSuchEntity"))
    return arn


def _create_template(iot, name: str, body: str, role_arn: str) -> dict:
    """CreateProvisioningTemplate, retried while a new role is not yet assumable by IoT."""
    delay = 1.0
    for attempt in range(10):
        try:
            return iot.create_provisioning_template(
                templateName=name, templateBody=body, provisioningRoleArn=role_arn,
                enabled=False, tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _delete_template(iot, name: str) -> None:
    """Delete the non-default versions, then the template."""
    for v in iot.list_provisioning_template_versions(templateName=name)["versions"]:
        if not v["isDefaultVersion"]:
            iot.delete_provisioning_template_version(templateName=name, versionId=v["versionId"])
    iot.delete_provisioning_template(templateName=name)


def _versions(iot, name: str) -> list[dict]:
    """Every ListProvisioningTemplateVersions item, across all pages."""
    out: list[dict] = []
    token = None
    for _ in range(50):
        req = {"templateName": name, "maxResults": 2}
        if token:
            req["nextToken"] = token
        page = iot.list_provisioning_template_versions(**req)
        out.extend(page["versions"])
        token = page.get("nextToken")
        if not token:
            return out
    raise AssertionError("ListProvisioningTemplateVersions kept returning a nextToken")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListProvisioningTemplateVersions item matches DescribeProvisioningTemplateVersion on
    versionId, creationDate and isDefaultVersion, and exactly the version set as default says so.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _provisioning_role(ctx, iam)
    name = ctx.unique_name("sim2real-ptv-")

    first = _create_template(iot, name, _body("one-"), role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_template(iot, name), "ResourceNotFoundException"))
    second = iot.create_provisioning_template_version(
        templateName=name, templateBody=_body("two-"), setAsDefault=False)
    third = iot.create_provisioning_template_version(
        templateName=name, templateBody=_body("three-"), setAsDefault=True)
    ids = [first["defaultVersionId"], second["versionId"], third["versionId"]]
    assert len(set(ids)) == 3, f"three versions were created but got ids {ids!r}"

    listed = _versions(iot, name)
    by_id = {v["versionId"]: v for v in listed}
    assert sorted(by_id) == sorted(ids) and len(listed) == 3, (
        f"ListProvisioningTemplateVersions returned ids {[v['versionId'] for v in listed]!r}, "
        f"expected {sorted(ids)!r} once each"
    )
    described = {}
    for vid in ids:
        d = iot.describe_provisioning_template_version(templateName=name, versionId=vid)
        described[vid] = d
        for field in _SHARED:
            assert by_id[vid][field] == d[field], (
                f"version {vid}: list {field}={by_id[vid][field]!r}, describe {field}={d[field]!r}"
            )
    defaults = sorted(vid for vid, d in described.items() if d["isDefaultVersion"])
    assert defaults == [third["versionId"]], (
        f"versions marked default {defaults!r}, expected only the one set as default "
        f"{third['versionId']!r}"
    )
    template = iot.describe_provisioning_template(templateName=name)
    assert template["defaultVersionId"] == third["versionId"], (
        f"template defaultVersionId {template['defaultVersionId']!r}, expected {third['versionId']!r}"
    )
    stamps = [described[vid]["creationDate"] for vid in ids]
    assert stamps == sorted(stamps), f"creationDate does not follow creation order: {stamps!r}"
    assert json.loads(described[ids[1]]["templateBody"]) == json.loads(_body("two-")), (
        "DescribeProvisioningTemplateVersion did not return the body version two was created with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

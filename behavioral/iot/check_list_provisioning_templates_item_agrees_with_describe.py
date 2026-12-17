"""list-provisioning-templates-item-agrees-with-describe."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-provisioning-templates-item-agrees-with-describe"
GROUP = "relation"
SERVICES = ["iot"]

_FIELDS = (
    "creationDate", "description", "enabled", "lastModifiedDate",
    "templateArn", "templateName", "type",
)
_ROLE_NOT_READY = "The provisioning role cannot be assumed by AWS IoT"


def _template_body(attribute: str) -> str:
    return json.dumps({
        "Parameters": {"SerialNumber": {"Type": "String"}},
        "Resources": {
            "device": {
                "Type": "AWS::IoT::Thing",
                "Properties": {
                    "ThingName": {"Ref": "SerialNumber"},
                    "AttributePayload": {"line": attribute},
                },
            },
            "cert": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "Inactive"},
            },
        },
    })


def _undo(fn, *missing: str):
    """Teardown that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _role_for_iot(ctx, iam) -> str:
    """A role trusted by AWS IoT with an inline grant to register things."""
    role = ctx.unique_name("sim2real-iot-prov-rel-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["iot:CreateThing"], "Resource": "*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="things", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="things"), "NoSuchEntity")
    )
    return arn


def _make(ctx, iot, name, role_arn, *, description, enabled, attribute) -> None:
    """CreateProvisioningTemplate, waiting out only the new role's propagation."""
    for attempt in range(10):
        try:
            iot.create_provisioning_template(
                templateName=name, description=description, enabled=enabled,
                templateBody=_template_body(attribute), provisioningRoleArn=role_arn,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or err.get("Message") != _ROLE_NOT_READY:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo(lambda n=name: iot.delete_provisioning_template(templateName=n),
                         "ResourceNotFoundException"))


def _listed(iot, names: set[str]) -> dict[str, dict]:
    """The ListProvisioningTemplates items for ``names``, across every page."""
    found, token = {}, None
    for _ in range(260):
        kwargs = {"nextToken": token} if token else {}
        resp = iot.list_provisioning_templates(**kwargs)
        for item in resp["templates"]:
            if item["templateName"] in names:
                found[item["templateName"]] = item
        token = resp.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListProvisioningTemplates did not stop paging within 260 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListProvisioningTemplates item and DescribeProvisioningTemplate agree on every summary
    field of the same template, including after an update that changes it.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ProvisioningTemplateSummary.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _role_for_iot(ctx, iam)

    on_name = ctx.unique_name("sim2real-rel-on-")
    off_name = ctx.unique_name("sim2real-rel-off-")
    _make(ctx, iot, on_name, role_arn, description="assembly line north", enabled=True,
          attribute="north")
    _make(ctx, iot, off_name, role_arn, description="assembly line south", enabled=True,
          attribute="south")
    before = iot.describe_provisioning_template(templateName=off_name)
    assert before["enabled"] is True, f"a template created enabled described as {before['enabled']!r}"

    iot.update_provisioning_template(
        templateName=off_name, description="assembly line south, retired", enabled=False,
    )
    expected = {
        on_name: {"description": "assembly line north", "enabled": True},
        off_name: {"description": "assembly line south, retired", "enabled": False},
    }

    deadline = time.monotonic() + 60
    while True:
        items = _listed(iot, set(expected))
        settled = all(
            n in items and all(items[n].get(k) == v for k, v in want.items())
            for n, want in expected.items()
        )
        if settled or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(items) == set(expected), (
        f"ListProvisioningTemplates showed {len(items)} of the 2 created templates"
    )

    for name, want in expected.items():
        item = items[name]
        desc = iot.describe_provisioning_template(templateName=name)
        for key, value in want.items():
            assert desc[key] == value, f"Describe {key} was {desc[key]!r}, expected {value!r}"
        missing = [f for f in _FIELDS if f not in item or f not in desc]
        assert not missing, f"fields absent from the list item or Describe: {missing!r}"
        differ = {f: (item[f], desc[f]) for f in _FIELDS if item[f] != desc[f]}
        assert not differ, f"list item and Describe disagree on {differ!r}"
        assert item["templateArn"] == (
            f"arn:aws:iot:{ctx.region}:{ctx.account}:provisioningtemplate/{name}"
        ), "the listed templateArn does not name the template in this account and Region"
        assert item["type"] == "FLEET_PROVISIONING", (
            f"a template created without a type listed as {item['type']!r}"
        )
        if name == off_name:
            assert desc["creationDate"] == before["creationDate"], (
                "UpdateProvisioningTemplate changed the template's creationDate"
            )
            assert desc["lastModifiedDate"] > desc["creationDate"], (
                f"after the update lastModifiedDate {desc['lastModifiedDate']!r} is not later than "
                f"creationDate {desc['creationDate']!r}"
            )
        else:
            assert desc["lastModifiedDate"] >= desc["creationDate"], (
                f"lastModifiedDate {desc['lastModifiedDate']!r} precedes creationDate "
                f"{desc['creationDate']!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""list-provisioning-template-versions-max-results-one-and-unissued-token-read-whole-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-provisioning-template-versions-max-results-one-and-unissued-token-read-whole-list"
GROUP = "fleet-provisioning"
SERVICES = ["iot"]

_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _body(revision: int) -> str:
    """A fleet provisioning template whose certificate's thing carries ``revision`` as an attribute."""
    return json.dumps(
        {
            "Parameters": {
                "SerialNumber": {"Type": "String"},
                "AWS::IoT::Certificate::Id": {"Type": "String"},
            },
            "Resources": {
                "certificate": {
                    "Type": "AWS::IoT::Certificate",
                    "Properties": {
                        "CertificateId": {"Ref": "AWS::IoT::Certificate::Id"},
                        "Status": "Active",
                    },
                },
                "thing": {
                    "Type": "AWS::IoT::Thing",
                    "Properties": {
                        "ThingName": {"Ref": "SerialNumber"},
                        "AttributePayload": {"revision": str(revision)},
                    },
                }
            },
        }
    )


def _delete_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="register-things")
    iam.delete_role(RoleName=role)


def _create_template(iot, name: str, role_arn: str) -> dict:
    """CreateProvisioningTemplate, retried only while IoT cannot yet assume the new role."""
    delay = 2.0
    for attempt in range(8):
        try:
            return iot.create_provisioning_template(
                templateName=name,
                templateBody=_body(1),
                provisioningRoleArn=role_arn,
                enabled=False,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err.get("Message") == "The provisioning role cannot be assumed by AWS IoT"
            if not pending or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the provisioning role never became assumable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProvisioningTemplateVersions with maxResults=1 returns all four versions on one page with
    no nextToken, and a nextToken never issued reads that same whole list, version 3 the one default.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ptpage-")
    role = ctx.unique_name("sim2real-ptpage-role-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="register-things",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iot:CreateThing", "iot:DescribeThing"],
                        "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/*",
                    }
                ],
            }
        ),
    )

    created = _create_template(iot, name, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: iot.delete_provisioning_template(templateName=name), "ResourceNotFoundException"
        )
    )
    assert created["defaultVersionId"] == 1, f"a new template's default version is {created['defaultVersionId']!r}"

    made = [1]
    for revision in (2, 3, 4):
        made_version = iot.create_provisioning_template_version(
            templateName=name, templateBody=_body(revision), setAsDefault=(revision == 3)
        )
        made.append(made_version["versionId"])
    assert made == [1, 2, 3, 4], f"versions were numbered {made!r}, expected 1 through 4"

    expected = {(1, False), (2, False), (3, True), (4, False)}
    deadline = time.monotonic() + 60
    while True:
        resp = iot.list_provisioning_template_versions(templateName=name)
        assert "nextToken" not in resp, "four versions do not fit one default-sized page"
        full = [(row["versionId"], row["isDefaultVersion"]) for row in resp["versions"]]
        if len(full) == len(expected) and set(full) == expected:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the unpaged list never held versions 1-4 with only 3 default: {full!r}"
            )
        time.sleep(1.0)

    page = iot.list_provisioning_template_versions(templateName=name, maxResults=1)
    limited = [(row["versionId"], row["isDefaultVersion"]) for row in page["versions"]]
    assert len(limited) == len(full), (
        f"maxResults=1 returned a page of {len(limited)} versions; the unpaged list holds {len(full)}"
    )
    assert "nextToken" not in page, "maxResults=1 over the whole list issued a nextToken"
    assert limited == full, f"maxResults=1 read {limited!r}; the unpaged list is {full!r}"

    forged = iot.list_provisioning_template_versions(
        templateName=name, maxResults=1, nextToken=_FORGED_TOKEN
    )
    forged_rows = [(row["versionId"], row["isDefaultVersion"]) for row in forged["versions"]]
    assert forged_rows == full, f"an unissued nextToken read {forged_rows!r}; the unpaged list is {full!r}"
    assert "nextToken" not in forged, "the read with an unissued nextToken issued a further token"

    described = iot.describe_provisioning_template(templateName=name)
    assert described["defaultVersionId"] == 3, (
        f"DescribeProvisioningTemplate names default {described['defaultVersionId']!r}, expected 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""list-provisioning-templates-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-provisioning-templates-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iot"]

_NOT_ASSUMABLE = "The provisioning role cannot be assumed by AWS IoT"
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"
_EXPECTED_MESSAGE = "Invalid Token"


def _cleanup(fn, *absent: str):
    """Run ``fn`` at teardown; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListProvisioningTemplates refuses a nextToken it never issued, while the token it did
    issue for the same listing still returns the next page.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListProvisioningTemplates.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-iot-prov-tok-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "iot:CreateThing", "Resource": "*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="thing", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="thing"), "NoSuchEntity")
    )

    body = json.dumps({"Resources": {
        "device": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": "fixed-device-name"}},
        "key": {"Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"},
                               "Status": "Active"}},
    }})
    names = [ctx.unique_name("sim2real-tok-a-"), ctx.unique_name("sim2real-tok-b-")]
    for name in names:
        for attempt in range(10):
            try:
                iot.create_provisioning_template(
                    templateName=name, templateBody=body, provisioningRoleArn=role_arn,
                    tags=[{"Key": "sim2real", "Value": CHECK}],
                )
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "InvalidRequestException" or err.get("Message") != _NOT_ASSUMABLE:
                    raise
                if attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        ctx.on_cleanup(_cleanup(lambda n=name: iot.delete_provisioning_template(templateName=n),
                                "ResourceNotFoundException"))

    first = iot.list_provisioning_templates(maxResults=1)
    issued = first.get("nextToken")
    assert len(first["templates"]) == 1, f"maxResults=1 returned {len(first['templates'])} items"
    assert issued, "a listing holding at least 2 templates returned no nextToken at maxResults=1"

    got = _refusal(lambda: iot.list_provisioning_templates(maxResults=1, nextToken=_FORGED_TOKEN))
    assert got == ("InvalidRequestException", _EXPECTED_MESSAGE), (
        f"an unissued nextToken gave {got!r}"
    )

    second = iot.list_provisioning_templates(maxResults=1, nextToken=issued)
    assert len(second["templates"]) == 1, (
        f"the issued token returned {len(second['templates'])} items, expected 1"
    )
    assert second["templates"][0]["templateName"] != first["templates"][0]["templateName"], (
        "the issued token returned the first page's template again"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

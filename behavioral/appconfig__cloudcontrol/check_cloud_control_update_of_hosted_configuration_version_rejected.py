"""cloud-control-update-of-hosted-configuration-version-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-control-update-of-hosted-configuration-version-rejected"
GROUP = "unsupported-action"
SERVICES = ["appconfig", "cloudcontrol"]

HCV = "AWS::AppConfig::HostedConfigurationVersion"
PROFILE = "AWS::AppConfig::ConfigurationProfile"
_DONE = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_ID = r"[a-z0-9]{4,7}"


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _await_request(cc, token, label):
    """Poll a Cloud Control request until it reaches a terminal status; raise after 180 s."""
    limit = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _DONE:
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"{label} still {event['OperationStatus']!r} after 180 s")
        time.sleep(2)


def _refused(call):
    """(Code, Message) of the ClientError ``call`` raises; succeeding fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses UpdateResource on a hosted configuration version, a type without an
    update handler, and AppConfig still serves the version's original content and description,
    while the same patch on its configuration profile is applied.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    ac = ctx.client("appconfig")
    cc = ctx.client("cloudcontrol")
    tag = {"sim2real": CHECK}

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-hcvu-"), Tags=tag)["Id"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_application(ApplicationId=app_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"application id {app_id!r} is not 4-7 lowercase alphanumerics"

    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name="settings", LocationUri="hosted", Description="as created",
        Tags=tag)["Id"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id), "ResourceNotFoundException"))
    assert re.fullmatch(_ID, profile_id), f"profile id {profile_id!r} is not 4-7 alphanumerics"

    body = json.dumps({"mode": "steady", "limit": 7}).encode()
    made = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=body,
        ContentType="application/json", Description="first cut")
    number = made["VersionNumber"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number),
        "ResourceNotFoundException"))
    assert number == 1, f"the first hosted version is numbered {number!r}, expected 1"

    # Positive control: the profile the version belongs to accepts the same kind of patch.
    patch = json.dumps([{"op": "replace", "path": "/Description", "value": "patched"}])
    token = cc.update_resource(TypeName=PROFILE, Identifier=f"{app_id}|{profile_id}",
                               PatchDocument=patch)["ProgressEvent"]["RequestToken"]
    outcome = _await_request(cc, token, "profile update")
    assert outcome["OperationStatus"] == "SUCCESS", f"the profile update ended {outcome!r}"
    profile_desc = ac.get_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id).get("Description")
    assert profile_desc == "patched", (
        f"AppConfig reads the profile Description {profile_desc!r} after the patch, not 'patched'")

    ident = f"{app_id}|{profile_id}|{number}"
    got = _refused(lambda: cc.update_resource(TypeName=HCV, Identifier=ident, PatchDocument=patch))
    want = ("UnsupportedActionException", f"Resource type {HCV} does not support UPDATE action")
    assert got == want, f"UpdateResource on the hosted version gave {got!r}, expected {want!r}"

    kept = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number)
    content = kept["Content"].read()
    assert content == body, f"after the refused update AppConfig serves {content!r}, not {body!r}"
    assert kept.get("Description") == "first cut", (
        f"after the refused update the version reads Description {kept.get('Description')!r}")
    listed = [v["VersionNumber"] for v in ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)["Items"]]
    assert listed == [number], f"the profile lists versions {listed!r}, expected only [{number}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

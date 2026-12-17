"""update-resource-of-hosted-configuration-version-refused-as-unsupported."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-of-hosted-configuration-version-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

VERSION_TYPE = "AWS::AppConfig::HostedConfigurationVersion"
PROFILE_TYPE = "AWS::AppConfig::ConfigurationProfile"
DONE_STATES = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
PAYLOAD = b'{"palette": "amber", "limit": 3}'
APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")
REQUEST_TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _undo(action, *gone_codes):
    """Run ``action`` as teardown; only the listed not-found codes count as already deleted."""

    def runner():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return runner


def _final_event(cc, token, label):
    """Poll GetResourceRequestStatus for ``token`` until the request ends (at most 180 s)."""
    stop = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE_STATES:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still unfinished after 180 s: {event!r}")
        time.sleep(2)


def _refused(call):
    """(code, message) of the error ``call`` raises; returning normally fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses UpdateResource for AWS::AppConfig::HostedConfigurationVersion with
    UnsupportedActionException and the stored version keeps its content and description, while
    the configuration profile that holds it accepts the same kind of patch.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")
    appconfig = ctx.client("appconfig")
    label = ctx.unique_name("sim2real-cc-hcv-")

    app_id = appconfig.create_application(
        Name=label, Tags={"sim2real": CHECK})["Id"]
    ctx.on_cleanup(_undo(lambda: appconfig.delete_application(ApplicationId=app_id),
                         "ResourceNotFoundException"))
    profile_id = appconfig.create_configuration_profile(
        ApplicationId=app_id, Name="settings", LocationUri="hosted",
        Description="profile-before", Tags={"sim2real": CHECK})["Id"]
    ctx.on_cleanup(_undo(lambda: appconfig.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id), "ResourceNotFoundException"))
    for what, ident in (("application", app_id), ("configuration profile", profile_id)):
        assert isinstance(ident, str) and APPCONFIG_ID.fullmatch(ident), (
            f"AppConfig answered a {what} Id of {len(str(ident))} characters, expected 4 to 7 "
            f"lower-case letters or digits"
        )
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=PAYLOAD,
        ContentType="application/json", Description="version-before")["VersionNumber"]
    ctx.on_cleanup(_undo(lambda: appconfig.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version),
        "ResourceNotFoundException"))
    assert isinstance(version, int) and version >= 1, (
        f"AppConfig answered VersionNumber {version!r}, expected an integer of at least 1"
    )

    version_ident = f"{app_id}|{profile_id}|{version}"
    read = cc.get_resource(TypeName=VERSION_TYPE, Identifier=version_ident)
    model = json.loads(read["ResourceDescription"]["Properties"])
    assert read["ResourceDescription"]["Identifier"] == version_ident, (
        f"GetResource answered identifier {read['ResourceDescription']['Identifier']!r}, "
        f"expected the compound identifier of version {version}"
    )
    assert model.get("Content") == PAYLOAD.decode(), (
        f"Cloud Control reads the version's Content as {model.get('Content')!r}, "
        f"expected {PAYLOAD.decode()!r}"
    )

    # Legal neighbour: the profile owning the version takes a Description patch.
    profile_patch = json.dumps([{"op": "replace", "path": "/Description",
                                 "value": "profile-after"}])
    start = cc.update_resource(TypeName=PROFILE_TYPE, Identifier=f"{app_id}|{profile_id}",
                               PatchDocument=profile_patch)["ProgressEvent"]
    token = start.get("RequestToken")
    assert isinstance(token, str) and REQUEST_TOKEN.fullmatch(token), (
        f"UpdateResource answered a RequestToken of {len(str(token))} characters, expected 1 to "
        f"128 characters of letters, digits, '+', '/', '=' or '-'"
    )
    ended = _final_event(cc, token, "profile update")
    assert ended["OperationStatus"] == "SUCCESS", f"the profile update ended {ended!r}"
    profile_desc = appconfig.get_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id).get("Description")
    assert profile_desc == "profile-after", (
        f"AppConfig reads the profile Description as {profile_desc!r}, expected 'profile-after'"
    )

    version_patch = json.dumps([{"op": "replace", "path": "/Description",
                                 "value": "version-after"}])
    got = _refused(lambda: cc.update_resource(
        TypeName=VERSION_TYPE, Identifier=version_ident, PatchDocument=version_patch))
    expected = ("UnsupportedActionException",
                f"Resource type {VERSION_TYPE} does not support UPDATE action")
    assert got == expected, f"expected {expected!r}, got {got!r}"

    stored = appconfig.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version)
    body = stored["Content"].read()
    assert stored.get("Description") == "version-before", (
        f"after the refused update AppConfig reads the version Description as "
        f"{stored.get('Description')!r}, expected 'version-before'"
    )
    assert body == PAYLOAD, f"after the refused update the version holds {body!r}"

    listed = appconfig.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)["Items"]
    numbers = sorted(item["VersionNumber"] for item in listed)
    assert numbers == [version], (
        f"the profile lists versions {numbers!r}; the refused update must not add one to {version}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

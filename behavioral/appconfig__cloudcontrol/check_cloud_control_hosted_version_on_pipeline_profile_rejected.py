"""cloud-control-hosted-version-on-pipeline-profile-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-control-hosted-version-on-pipeline-profile-rejected"
GROUP = "location"
SERVICES = ["appconfig", "cloudcontrol"]

HCV = "AWS::AppConfig::HostedConfigurationVersion"
_FINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _allow_gone(undo):
    """A cleanup where only ResourceNotFoundException means the resource is already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


def _outcome(cc, token):
    """The terminal ProgressEvent of Cloud Control request ``token``; raise after 180 s."""
    stop = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _FINAL:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after 180 s")
        time.sleep(2)


def _drop(cc, identifier):
    """Delete a hosted version through Cloud Control and wait for the request to end."""
    try:
        token = cc.delete_resource(TypeName=HCV, Identifier=identifier)["ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _outcome(cc, token)
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"deleting the hosted version ended {event!r}")


def _store(ctx, cc, app_id, profile_id, text):
    """Cloud Control CreateResource of a plain-text hosted version; registers its delete."""
    desired = {"ApplicationId": app_id, "ConfigurationProfileId": profile_id,
               "Content": text, "ContentType": "text/plain"}
    token = cc.create_resource(TypeName=HCV, DesiredState=json.dumps(desired))[
        "ProgressEvent"]["RequestToken"]
    event = _outcome(cc, token)
    if event.get("Identifier"):
        ctx.on_cleanup(lambda i=event["Identifier"]: _drop(cc, i))
    return event


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control cannot store a hosted version on a profile whose LocationUri names a pipeline:
    the create ends FAILED and AppConfig holds no version there, while a hosted profile takes it.
    """
    ac = ctx.client("appconfig")
    cc = ctx.client("cloudcontrol")
    tag = {"sim2real": CHECK}

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-hcvp-"), Tags=tag)["Id"]
    ctx.on_cleanup(_allow_gone(lambda: ac.delete_application(ApplicationId=app_id)))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id {app_id!r} has an odd shape"
    profiles = {}
    uri = f"codepipeline://{ctx.unique_name('sim2real-xsvc-pipe-')}"
    for label, location in (("hosted", "hosted"), ("pipeline", uri)):
        made = ac.create_configuration_profile(ApplicationId=app_id, Name=label,
                                               LocationUri=location, Tags=tag)
        ctx.on_cleanup(_allow_gone(lambda i=made["Id"]: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=i)))
        assert made["LocationUri"] == location, f"the {label} profile echoes {made['LocationUri']!r}"
        profiles[label] = made["Id"]

    control = _store(ctx, cc, app_id, profiles["hosted"], "level=info")
    assert control["OperationStatus"] == "SUCCESS", f"the hosted profile's create ended {control!r}"
    number = int(control["Identifier"].split("|")[2])
    body = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profiles["hosted"],
        VersionNumber=number)["Content"].read()
    assert body == b"level=info", f"AppConfig serves {body!r} for the hosted version"

    refused = _store(ctx, cc, app_id, profiles["pipeline"], "level=info")
    assert (refused["OperationStatus"], refused.get("ErrorCode")) == ("FAILED", "InvalidRequest"), (
        f"the pipeline profile's create ended {refused['OperationStatus']!r} with ErrorCode "
        f"{refused.get('ErrorCode')!r}, expected FAILED with InvalidRequest")
    head, _, tail = refused.get("StatusMessage", "").partition(" (Service: AppConfig, ")
    assert head == f"Invalid location URI (must be 'hosted'): {uri}", (
        f"the refusal's StatusMessage begins {head!r}, expected the location URI refusal for {uri!r}")
    assert tail.startswith("Status Code: 400,"), f"the refusal names AppConfig status {tail[:30]!r}"
    assert not refused.get("Identifier"), "the refused create still reported an identifier"
    held = ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profiles["pipeline"])["Items"]
    assert held == [], f"the pipeline profile holds {len(held)} hosted version(s) after the refusal"
    hosted = [v["VersionNumber"] for v in ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profiles["hosted"])["Items"]]
    assert hosted == [number], f"the hosted profile lists {hosted!r}, expected [{number}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""cloud-control-delete-removes-hosted-version-from-appconfig."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-control-delete-removes-hosted-version-from-appconfig"
GROUP = "lifecycle"
SERVICES = ["appconfig", "cloudcontrol"]

HCV = "AWS::AppConfig::HostedConfigurationVersion"
_ENDED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _skip_missing(undo):
    """A cleanup for which only ResourceNotFoundException means already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


def _settled(cc, token):
    """The ProgressEvent of request ``token`` once it is terminal; raise after 180 s."""
    stop = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _ENDED:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after 180 s")
        time.sleep(2)


def _listed(cc, model):
    """Every identifier Cloud Control lists for hosted versions under ``model``, all pages."""
    found, token = [], None
    while True:
        kwargs = {"TypeName": HCV, "ResourceModel": json.dumps(model)}
        if token:
            kwargs["NextToken"] = token
        page = cc.list_resources(**kwargs)
        found += [d["Identifier"] for d in page["ResourceDescriptions"]]
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _until_listed(cc, model, want):
    """Poll the Cloud Control listing until it equals ``want``; raise with the last answer."""
    stop = time.monotonic() + 60
    while True:
        got = _listed(cc, model)
        if got == want or time.monotonic() > stop:
            assert got == want, f"Cloud Control lists {got!r}, expected {want!r}"
            return
        time.sleep(2)


def _failure(call):
    """(Code, Message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {reply!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Hosted versions made with AppConfig appear in Cloud Control's listing, and a Cloud Control
    DeleteResource of one makes AppConfig answer not-found for it while its sibling is still served.
    """
    ac = ctx.client("appconfig")
    cc = ctx.client("cloudcontrol")
    tag = {"sim2real": CHECK}

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-hcvd-"), Tags=tag)["Id"]
    ctx.on_cleanup(_skip_missing(lambda: ac.delete_application(ApplicationId=app_id)))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id {app_id!r} has an odd shape"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name="limits", LocationUri="hosted", Tags=tag)["Id"]
    ctx.on_cleanup(_skip_missing(lambda: ac.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)))
    assert re.fullmatch(r"[a-z0-9]{4,7}", profile_id), f"profile id {profile_id!r} has an odd shape"

    bodies = {}
    for text in ("alpha=1", "beta=2"):
        number = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=text.encode(),
            ContentType="text/plain")["VersionNumber"]
        ctx.on_cleanup(_skip_missing(lambda n=number: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=n)))
        bodies[number] = text.encode()
    first, second = sorted(bodies)
    assert (first, second) == (1, 2), f"the two versions are numbered {first!r} and {second!r}"

    model = {"ApplicationId": app_id, "ConfigurationProfileId": profile_id}
    doomed, kept = f"{app_id}|{profile_id}|{first}", f"{app_id}|{profile_id}|{second}"
    _until_listed(cc, model, sorted([doomed, kept]))

    token = cc.delete_resource(TypeName=HCV, Identifier=doomed)["ProgressEvent"]["RequestToken"]
    event = _settled(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"the Cloud Control delete ended {event!r}"

    got = _failure(lambda: ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=first))
    want = ("ResourceNotFoundException",
            f"Hosted Configuration Version with Application Id {app_id}, Configuration Profile Id "
            f"{profile_id}, and Version {first} could not be found for account {ctx.account}")
    assert got == want, f"AppConfig read of the deleted version gave {got!r}, expected {want!r}"

    alive = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=second)
    served = alive["Content"].read()
    assert served == bodies[second], f"the sibling version now serves {served!r}"
    numbers = [v["VersionNumber"] for v in ac.list_hosted_configuration_versions(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)["Items"]]
    assert numbers == [second], f"AppConfig lists versions {numbers!r}, expected [{second}]"
    _until_listed(cc, model, [kept])

    again = _failure(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=first))
    assert again == want, f"deleting the gone version through AppConfig gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

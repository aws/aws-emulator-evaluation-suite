"""update-resource-of-appconfig-deployment-refused-as-unsupported."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-of-appconfig-deployment-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

ENDED = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
TAGS = [{"Key": "sim2real", "Value": CHECK}]
DEPLOYMENT_STATES = {"BAKING", "VALIDATING", "DEPLOYING", "COMPLETE", "ROLLING_BACK",
                     "ROLLED_BACK", "REVERTED"}


def _settle(cc, token, what):
    """The terminal ProgressEvent of request ``token``, polled for at most 240 s."""
    deadline = time.monotonic() + 240
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in ENDED:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not finish within 240 s: {event!r}")
        time.sleep(2)


def _remove(cc, type_name, identifier):
    """Delete through Cloud Control and wait; a resource already gone counts as deleted."""
    try:
        token = cc.delete_resource(TypeName=type_name, Identifier=identifier)[
            "ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _settle(cc, token, f"delete of {type_name}")
    if event["OperationStatus"] == "SUCCESS" or event.get("ErrorCode") == "NotFound":
        return
    raise AssertionError(f"delete of {type_name} {identifier!r} ended {event!r}")


def _make(ctx, cc, type_name, desired):
    """Create ``type_name`` through Cloud Control, register its delete, return its identifier."""
    token = cc.create_resource(TypeName=type_name, DesiredState=json.dumps(desired))[
        "ProgressEvent"]["RequestToken"]
    event = _settle(cc, token, f"create of {type_name}")
    if event.get("Identifier"):
        ctx.on_cleanup(lambda i=event["Identifier"]: _remove(cc, type_name, i))
    assert event["OperationStatus"] == "SUCCESS", f"create of {type_name} ended {event!r}"
    return event["Identifier"]


def _model(cc, type_name, identifier):
    desc = cc.get_resource(TypeName=type_name, Identifier=identifier)["ResourceDescription"]
    return json.loads(desc["Properties"])


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses UpdateResource for AWS::AppConfig::Deployment, a type with no update
    handler, and the deployment is unchanged, while an environment of the same application updates.
    """
    cc = ctx.client("cloudcontrol")
    stem = ctx.unique_name("sim2real-cc-acfg-")

    app_id = _make(ctx, cc, "AWS::AppConfig::Application", {"Name": stem, "Tags": TAGS})
    env_ident = _make(ctx, cc, "AWS::AppConfig::Environment", {
        "ApplicationId": app_id, "Name": "live", "Description": "first", "Tags": TAGS})
    env_id = env_ident.split("|")[1]
    profile_ident = _make(ctx, cc, "AWS::AppConfig::ConfigurationProfile", {
        "ApplicationId": app_id, "Name": "flags", "LocationUri": "hosted", "Tags": TAGS})
    profile_id = profile_ident.split("|")[1]
    version_ident = _make(ctx, cc, "AWS::AppConfig::HostedConfigurationVersion", {
        "ApplicationId": app_id, "ConfigurationProfileId": profile_id,
        "Content": json.dumps({"enabled": True}), "ContentType": "application/json"})
    strategy_id = _make(ctx, cc, "AWS::AppConfig::DeploymentStrategy", {
        "Name": stem, "DeploymentDurationInMinutes": 0, "GrowthFactor": 100,
        "FinalBakeTimeInMinutes": 0, "ReplicateTo": "NONE", "Tags": TAGS})
    deployment_ident = _make(ctx, cc, "AWS::AppConfig::Deployment", {
        "ApplicationId": app_id, "EnvironmentId": env_id, "ConfigurationProfileId": profile_id,
        "ConfigurationVersion": version_ident.split("|")[2], "DeploymentStrategyId": strategy_id,
        "Description": "rollout one", "Tags": TAGS})
    assert deployment_ident.split("|")[:2] == [app_id, env_id], (
        f"the deployment identifier has {len(deployment_ident.split('|'))} parts and does not "
        f"start with its application and environment"
    )

    # Legal neighbour: the environment the deployment targets takes the same kind of patch.
    patch = json.dumps([{"op": "replace", "path": "/Description", "value": "second"}])
    token = cc.update_resource(TypeName="AWS::AppConfig::Environment", Identifier=env_ident,
                               PatchDocument=patch)["ProgressEvent"]["RequestToken"]
    env_update = _settle(cc, token, "environment update")
    assert env_update["OperationStatus"] == "SUCCESS", f"environment update ended {env_update!r}"
    env_desc = _model(cc, "AWS::AppConfig::Environment", env_ident).get("Description")
    assert env_desc == "second", f"the environment reads Description {env_desc!r}, expected 'second'"

    before = _model(cc, "AWS::AppConfig::Deployment", deployment_ident)
    assert before.get("State") in DEPLOYMENT_STATES, (
        f"the deployment reads State {before.get('State')!r}, outside {sorted(DEPLOYMENT_STATES)}"
    )

    got = _refusal(lambda: cc.update_resource(
        TypeName="AWS::AppConfig::Deployment", Identifier=deployment_ident,
        PatchDocument=json.dumps([{"op": "replace", "path": "/Description", "value": "two"}])))
    want = ("UnsupportedActionException",
            "Resource type AWS::AppConfig::Deployment does not support UPDATE action")
    assert got == want, f"expected {want!r}, got {got!r}"

    after = _model(cc, "AWS::AppConfig::Deployment", deployment_ident)
    assert after.get("Description") == "rollout one", (
        f"after the refused update the deployment reads Description {after.get('Description')!r}, "
        f"expected 'rollout one'"
    )
    assert after.get("State") == before["State"], (
        f"after the refused update the deployment reads State {after.get('State')!r}, "
        f"expected {before['State']!r} as read before it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

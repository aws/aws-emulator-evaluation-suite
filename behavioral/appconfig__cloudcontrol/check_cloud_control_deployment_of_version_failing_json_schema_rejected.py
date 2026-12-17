"""cloud-control-deployment-of-version-failing-json-schema-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-control-deployment-of-version-failing-json-schema-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "cloudcontrol"]

HCV = "AWS::AppConfig::HostedConfigurationVersion"
DEPLOYMENT = "AWS::AppConfig::Deployment"
_TERMINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_SHORT_ID = r"[a-z0-9]{4,7}"
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "properties": {"replicas": {"type": "integer", "minimum": 1}},
    "required": ["replicas"],
    "additionalProperties": False,
}


def _tolerate_missing(undo):
    """A cleanup that treats only ResourceNotFoundException as already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


def _finish(cc, token, label):
    """The terminal ProgressEvent of Cloud Control request ``token``, within 240 s."""
    stop = time.monotonic() + 240
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _TERMINAL:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"{label} was still {event['OperationStatus']!r} after 240 s")
        time.sleep(2)


def _cc_delete(cc, type_name, identifier):
    """Delete through Cloud Control and wait for the request to end."""
    try:
        token = cc.delete_resource(TypeName=type_name, Identifier=identifier)[
            "ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _finish(cc, token, f"{type_name} delete")
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"deleting {type_name} ended {event!r}")


def _cc_create(ctx, cc, type_name, desired):
    """CreateResource ``type_name``; register its delete when a resource was made."""
    token = cc.create_resource(TypeName=type_name, DesiredState=json.dumps(desired))[
        "ProgressEvent"]["RequestToken"]
    event = _finish(cc, token, f"{type_name} create")
    if event.get("Identifier"):
        ctx.on_cleanup(lambda i=event["Identifier"]: _cc_delete(cc, type_name, i))
    return event


def _flat(state):
    """A state word with case and underscores dropped: AWS spells some in camel case."""
    return state.replace("_", "").upper()


def _env_ready(ac, app_id, env_id):
    """Wait until the environment leaves its deploying state; return that state, flattened."""
    stop = time.monotonic() + 240
    while True:
        state = _flat(ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"])
        if state in ("READYFORDEPLOYMENT", "ROLLEDBACK", "REVERTED"):
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"the environment was still {state!r} after 240 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control stores a hosted version that breaks the profile's JSON Schema, but its
    Deployment create ends FAILED and AppConfig records no deployment of it, while a conforming
    version deploys to COMPLETE through the same type.
    """
    ac = ctx.client("appconfig")
    cc = ctx.client("cloudcontrol")
    tag = {"sim2real": CHECK}

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-hcvs-"), Tags=tag)["Id"]
    ctx.on_cleanup(_tolerate_missing(lambda: ac.delete_application(ApplicationId=app_id)))
    assert re.fullmatch(_SHORT_ID, app_id), f"application id {app_id!r} has an odd shape"
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-hcvs-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, ReplicateTo="NONE", Tags=tag)["Id"]
    ctx.on_cleanup(_tolerate_missing(
        lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id)))
    assert re.fullmatch(_SHORT_ID, strategy_id), f"strategy id {strategy_id!r} has an odd shape"
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name="sizing", LocationUri="hosted", Tags=tag,
        Validators=[{"Type": "JSON_SCHEMA", "Content": json.dumps(_SCHEMA)}])["Id"]
    ctx.on_cleanup(_tolerate_missing(lambda: ac.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, DeletionProtectionCheck="BYPASS")))
    assert re.fullmatch(_SHORT_ID, profile_id), f"profile id {profile_id!r} has an odd shape"
    env_id = ac.create_environment(ApplicationId=app_id, Name="stage", Tags=tag)["Id"]
    ctx.on_cleanup(_tolerate_missing(lambda: ac.delete_environment(
        ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS")))
    assert re.fullmatch(_SHORT_ID, env_id), f"environment id {env_id!r} has an odd shape"

    versions = {}
    for label, doc in (("good", {"replicas": 3}), ("bad", {"replicas": "three"})):
        event = _cc_create(ctx, cc, HCV, {
            "ApplicationId": app_id, "ConfigurationProfileId": profile_id,
            "Content": json.dumps(doc), "ContentType": "application/json"})
        assert event["OperationStatus"] == "SUCCESS", f"storing the {label} version ended {event!r}"
        parts = event["Identifier"].split("|")
        assert parts[:2] == [app_id, profile_id] and len(parts) == 3, (
            f"the {label} version identifier has {len(parts)} parts, not app|profile|number")
        versions[label] = parts[2]

    base = {"ApplicationId": app_id, "EnvironmentId": env_id, "ConfigurationProfileId": profile_id,
            "DeploymentStrategyId": strategy_id}
    good = _cc_create(ctx, cc, DEPLOYMENT, {**base, "ConfigurationVersion": versions["good"]})
    assert good["OperationStatus"] == "SUCCESS", f"deploying the conforming version ended {good!r}"
    good_number = int(good["Identifier"].split("|")[2])
    settled = _env_ready(ac, app_id, env_id)
    assert settled == "READYFORDEPLOYMENT", f"after the good deployment the environment is {settled!r}"
    state = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                              DeploymentNumber=good_number)["State"]
    assert _flat(state) == "COMPLETE", f"AppConfig reads the conforming deployment as {state!r}"

    bad = _cc_create(ctx, cc, DEPLOYMENT, {**base, "ConfigurationVersion": versions["bad"]})
    assert (bad["OperationStatus"], bad.get("ErrorCode")) == ("FAILED", "InvalidRequest"), (
        f"deploying the schema-breaking version ended {bad['OperationStatus']!r} with "
        f"ErrorCode {bad.get('ErrorCode')!r}, expected FAILED with InvalidRequest")
    head, _, tail = bad.get("StatusMessage", "").partition(" (Service: AppConfig, ")
    want = ("Could not build JSON schema from invalid input:\n " + json.dumps(_SCHEMA)
            + ".\n Original error message:\n[message: \"instance type (string) does not match any"
            + " allowed primitive type (allowed: [\\\"integer\\\"])\" - parent node: /replicas]")
    assert head == want, f"the refusal's StatusMessage begins {head!r}, expected {want!r}"
    assert tail.startswith("Status Code: 400,"), f"the refusal names AppConfig status {tail[:30]!r}"
    assert not bad.get("Identifier"), "the refused deployment still reported an identifier"
    numbers = [d["DeploymentNumber"] for d in ac.list_deployments(
        ApplicationId=app_id, EnvironmentId=env_id)["Items"]]
    assert numbers == [good_number], (
        f"AppConfig lists deployments {numbers!r}, expected only the conforming {good_number}")
    after = _flat(ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"])
    assert after == "READYFORDEPLOYMENT", f"the refusal left the environment {after!r}"

    # Restore: with the validator removed the identical Deployment create goes through.
    ac.update_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Validators=[])
    again = _cc_create(ctx, cc, DEPLOYMENT, {**base, "ConfigurationVersion": versions["bad"]})
    assert again["OperationStatus"] == "SUCCESS", (
        f"without the validator the same deployment ended {again!r}")
    second = int(again["Identifier"].split("|")[2])
    assert _env_ready(ac, app_id, env_id) == "READYFORDEPLOYMENT", "the second deployment did not settle"
    deployed = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=second)
    assert (_flat(deployed["State"]), deployed["ConfigurationVersion"]) == ("COMPLETE", versions["bad"]), (
        f"the unvalidated deployment reads {deployed['State']!r} of version "
        f"{deployed['ConfigurationVersion']!r}, expected COMPLETE of {versions['bad']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

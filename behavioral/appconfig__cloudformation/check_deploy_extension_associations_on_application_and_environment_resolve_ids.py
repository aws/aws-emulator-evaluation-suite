"""deploy-extension-associations-on-application-and-environment-resolve-ids."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-extension-associations-on-application-and-environment-resolve-ids"
GROUP = "deploy"
SERVICES = ["appconfig", "cloudformation"]

_EXTENSION = "AWS.AppConfig.DeploymentNotificationsToEventBridge"
_APPCONFIG_ID = re.compile(r"^[a-z0-9]{4,7}$")
_FINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _wait_s(ctx, cap, floor=60.0):
    """How long a wait may run: ``cap``, cut to the runner's remaining budget, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _poll_until(read, done, budget_s, what):
    """Repeat ``read`` until ``done`` accepts it, pausing 2 s rising to 6 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _state(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _tear_down(ctx, cf, stack_id):
    """Delete by StackId once it settles; raise unless DELETE_COMPLETE."""
    if _state(cf, stack_id) == "DELETE_COMPLETE":
        return
    _poll_until(lambda: _state(cf, stack_id), _FINAL.__contains__,
                _wait_s(ctx, 300.0, floor=30.0), "stack before delete")
    cf.delete_stack(StackName=stack_id)
    end = _poll_until(lambda: _state(cf, stack_id), {"DELETE_COMPLETE", "DELETE_FAILED"}.__contains__,
                      _wait_s(ctx, 300.0, floor=30.0), "stack delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _association(target):
    return {"Type": "AWS::AppConfig::ExtensionAssociation", "Properties": {
        "ExtensionIdentifier": _EXTENSION,
        "ExtensionVersionNumber": 1,
        "ResourceIdentifier": {"Fn::Sub": target},
    }}


def _template(app_name, env_name):
    app_arn = "arn:${AWS::Partition}:appconfig:${AWS::Region}:${AWS::AccountId}:application/${App}"
    return json.dumps({"Resources": {
        "App": {"Type": "AWS::AppConfig::Application", "Properties": {"Name": app_name}},
        "Env": {"Type": "AWS::AppConfig::Environment",
                "Properties": {"ApplicationId": {"Ref": "App"}, "Name": env_name}},
        "OnApp": _association(app_arn),
        "OnEnv": _association(app_arn + "/environment/${Env}"),
    }, "Outputs": {
        "AppRef": {"Value": {"Ref": "App"}},
        "EnvRef": {"Value": {"Ref": "Env"}},
        "OnAppId": {"Value": {"Fn::GetAtt": ["OnApp", "Id"]}},
        "OnEnvId": {"Value": {"Fn::GetAtt": ["OnEnv", "Id"]}},
        "OnAppResourceArn": {"Value": {"Fn::GetAtt": ["OnApp", "ResourceArn"]}},
        "OnEnvRef": {"Value": {"Ref": "OnEnv"}},
    }})


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Ref of an AppConfig application and environment yields their generated ids, not names.

    Associations built from those ids read back from AppConfig with the matching ResourceArn.
    """
    cf = ctx.client("cloudformation")
    ac = ctx.client("appconfig")
    stack = ctx.unique_name("sim2real-xsvc-acext-")
    app_name, env_name = f"{stack}-app", "stage"

    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _tear_down(ctx, cf, made["id"]))
    made["id"] = cf.create_stack(StackName=stack, TemplateBody=_template(app_name, env_name),
                                 Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    stack_id = made["id"]
    assert f":stack/{stack}/" in stack_id, f"StackId {stack_id!r}"
    end = _poll_until(lambda: _state(cf, stack_id), _FINAL.__contains__, _wait_s(ctx, 400.0),
                      "stack create")
    assert end == "CREATE_COMPLETE", f"stack ended {end!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    partition = stack_id.split(":")[1]

    app_id, env_id = out["AppRef"], out["EnvRef"]
    assert _APPCONFIG_ID.match(app_id) and _APPCONFIG_ID.match(env_id), (
        f"Ref App {app_id!r} / Ref Env {env_id!r} are not AppConfig ids")
    apps = [a for page in ac.get_paginator("list_applications").paginate()
            for a in page["Items"] if a["Name"] == app_name]
    assert [a["Id"] for a in apps] == [app_id], f"ListApplications by name: {apps!r}"
    envs = [e for page in ac.get_paginator("list_environments").paginate(ApplicationId=app_id)
            for e in page["Items"]]
    assert [(e["Id"], e["Name"]) for e in envs] == [(env_id, env_name)], f"environments {envs!r}"

    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"
    env_arn = f"{app_arn}/environment/{env_id}"
    assert out["OnAppResourceArn"] == app_arn, f"GetAtt ResourceArn {out['OnAppResourceArn']!r}"
    assert out["OnEnvRef"] == out["OnEnvId"], f"Ref {out['OnEnvRef']!r} vs Id {out['OnEnvId']!r}"
    for assoc_id, target in ((out["OnAppId"], app_arn), (out["OnEnvId"], env_arn)):
        assert _APPCONFIG_ID.match(assoc_id), f"association id {assoc_id!r}"
        got = ac.get_extension_association(ExtensionAssociationId=assoc_id)
        assert (got["Id"], got["ResourceArn"], got["ExtensionVersionNumber"]) == (
            assoc_id, target, 1), f"association reads {got!r}"
        ext_arn = f"arn:{partition}:appconfig:{ctx.region}::extension/{_EXTENSION}/1"
        assert got["ExtensionArn"] == ext_arn, f"ExtensionArn {got['ExtensionArn']!r}"
        listed = [a["Id"] for page in ac.get_paginator("list_extension_associations").paginate(
            ResourceIdentifier=target) for a in page["Items"]]
        assert listed == [assoc_id], f"associations on {target.rsplit(':', 1)[1]!r}: {listed!r}"

    _tear_down(ctx, cf, stack_id)
    left = [a["Id"] for page in ac.get_paginator("list_applications").paginate()
            for a in page["Items"] if a["Name"] == app_name]
    assert left == [], f"application still listed after stack delete: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

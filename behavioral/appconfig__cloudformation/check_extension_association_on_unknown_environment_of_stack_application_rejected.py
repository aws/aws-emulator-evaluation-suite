"""extension-association-on-unknown-environment-of-stack-application-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "extension-association-on-unknown-environment-of-stack-application-rejected"
GROUP = "deploy"
SERVICES = ["appconfig", "cloudformation"]

_EXT = "AWS.AppConfig.DeploymentNotificationsToEventBridge"
_UNKNOWN_ENV = "zz00zz0"
_ENDED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_ID = re.compile(r"^[a-z0-9]{4,7}$")


def _cap_s(ctx, cap, floor=60.0):
    """``cap`` seconds, trimmed to the runner's remaining budget, never below ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _wait(read, done, budget_s, what):
    """Re-read until ``done``; 2 s between reads at first, up to 6 s."""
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


def _status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _delete(ctx, cf, stack_id):
    """Delete by StackId after it settles; raise unless DELETE_COMPLETE."""
    if _status(cf, stack_id) == "DELETE_COMPLETE":
        return
    _wait(lambda: _status(cf, stack_id), _ENDED.__contains__, _cap_s(ctx, 300.0, floor=30.0),
          "stack before delete")
    cf.delete_stack(StackName=stack_id)
    end = _wait(lambda: _status(cf, stack_id), {"DELETE_COMPLETE", "DELETE_FAILED"}.__contains__,
                _cap_s(ctx, 300.0, floor=30.0), "stack delete")
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _drop_association(ac, assoc_id):
    """Remove an association AppConfig should have refused; not-found means it is gone."""
    try:
        ac.delete_extension_association(ExtensionAssociationId=assoc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _template(app_name):
    """An application, one environment and an association on that environment."""
    return json.dumps({"Resources": {
        "App": {"Type": "AWS::AppConfig::Application", "Properties": {"Name": app_name}},
        "Env": {"Type": "AWS::AppConfig::Environment",
                "Properties": {"ApplicationId": {"Ref": "App"}, "Name": "stage"}},
        "Assoc": {"Type": "AWS::AppConfig::ExtensionAssociation", "Properties": {
            "ExtensionIdentifier": _EXT,
            "ExtensionVersionNumber": 1,
            "ResourceIdentifier": {"Fn::Sub": (
                "arn:${AWS::Partition}:appconfig:${AWS::Region}:${AWS::AccountId}"
                ":application/${App}/environment/${Env}")},
        }},
    }, "Outputs": {
        "AppId": {"Value": {"Ref": "App"}},
        "EnvId": {"Value": {"Ref": "Env"}},
        "AssocId": {"Value": {"Fn::GetAtt": ["Assoc", "Id"]}},
    }})


def _own_associations(ac, app_id):
    """Associations of the extension whose resource sits under application ``app_id``."""
    return sorted(
        a["ResourceArn"] for page in ac.get_paginator("list_extension_associations").paginate(
            ExtensionIdentifier=_EXT) for a in page["Items"]
        if f":application/{app_id}/" in a["ResourceArn"] + "/")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateExtensionAssociation on an environment id a deployed application lacks is NotFound.

    The stack's own association on that application's real environment reads back, and the
    refused call adds no association.
    """
    cf = ctx.client("cloudformation")
    ac = ctx.client("appconfig")
    name = ctx.unique_name("sim2real-xsvc-acenv-")

    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _delete(ctx, cf, made["id"]))
    made["id"] = cf.create_stack(StackName=name, TemplateBody=_template(f"{name}-app"),
                                 Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    assert f":stack/{name}/" in made["id"], f"StackId {made['id']!r}"
    end = _wait(lambda: _status(cf, made["id"]), _ENDED.__contains__, _cap_s(ctx, 400.0),
                "stack create")
    assert end == "CREATE_COMPLETE", f"stack ended {end!r}"

    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=made["id"])["Stacks"][0]["Outputs"]}
    app_id, env_id = out["AppId"], out["EnvId"]
    assert _ID.match(app_id) and _ID.match(env_id), f"Ref ids {app_id!r}, {env_id!r}"
    partition = made["id"].split(":")[1]
    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"

    # Positive control: the association on the application's own environment reads back.
    read = ac.get_extension_association(ExtensionAssociationId=out["AssocId"])
    assert read["ResourceArn"] == f"{app_arn}/environment/{env_id}", (
        f"control association on {read['ResourceArn']!r}")

    bad_arn = f"{app_arn}/environment/{_UNKNOWN_ENV}"
    try:
        wrong = ac.create_extension_association(
            ExtensionIdentifier=_EXT, ExtensionVersionNumber=1, ResourceIdentifier=bad_arn)
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        ctx.on_cleanup(lambda: _drop_association(ac, wrong["Id"]))
        raise AssertionError(f"association on an unknown environment was created: {wrong!r}")
    msg = re.fullmatch(
        r"Environment with ARN (?P<arn>\S+) could not be found for account (?P<acct>\d{12})\.",
        err.get("Message", ""))
    assert (err.get("Code"), status, msg is not None) == ("ResourceNotFoundException", 404, True), (
        f"refusal {err.get('Code')!r} {status} {err.get('Message')!r}")
    assert (msg["arn"], msg["acct"]) == (bad_arn, ctx.account), (
        "refusal names a different environment ARN or account")

    # The refusal added nothing: only the stack's association sits under the application.
    assert _own_associations(ac, app_id) == [f"{app_arn}/environment/{env_id}"], (
        "associations under the application changed after the refused call")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

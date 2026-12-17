"""create-deployment-malformed-configuration-merge-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-malformed-configuration-merge-rejected"
GROUP = "deployment-configuration"
SERVICES = ["greengrassv2"]
DEPLOYMENT_ID_FORM = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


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


def _wait(read, done, what: str, budget_s: float = 90.0):
    """Polls ``read`` until ``done`` holds on its value; raises naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last value {value!r}")
        time.sleep(1.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _cancel_and_delete(gg, deployment_id: str) -> None:
    """Deletes the deployment, cancelling it first while it is ACTIVE."""
    if gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _wait(lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
              lambda s: s != "ACTIVE", "the cancelled deployment to leave ACTIVE", budget_s=30.0)
    gg.delete_deployment(deploymentId=deployment_id)


def _deployment_ids(gg, target_arn: str) -> set:
    pages = gg.get_paginator("list_deployments").paginate(targetArn=target_arn, historyFilter="ALL")
    return {d["deploymentId"] for page in pages for d in page["deployments"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDeployment refuses a configurationUpdate merge that is not parseable JSON with a
    ValidationException naming the component, records no deployment for the target, and accepts
    the same document once it is well-formed.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/update-component-configurations.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    device = ctx.unique_name("sim2real-ggmrg-dev-")
    device_arn = iot.create_thing(thingName=device)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=device), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thing/{re.escape(device)}",
                        device_arn), f"CreateThing returned a thing ARN of unexpected form: {device_arn!r}"

    name = ctx.unique_name("sim2real-ggmrg-cmp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": "2.1.0",
        "ComponentConfiguration": {"DefaultConfiguration": {"interval": "60", "verbose": False}},
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "printf ready"}}],
    }
    arn = gg.create_component_version(inlineRecipe=json.dumps(recipe).encode(),
                                      tags={"sim2real": CHECK})["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=arn), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:greengrass:{re.escape(ctx.region)}:{ctx.account}:components:"
                        rf"{re.escape(name)}:versions:2\.1\.0", arn), (
        f"CreateComponentVersion returned a component ARN of unexpected form: {arn!r}"
    )
    state = _wait(lambda: gg.describe_component(arn=arn)["status"]["componentState"],
                  lambda s: s in ("DEPLOYABLE", "FAILED"), "component validation to finish")
    assert state == "DEPLOYABLE", f"the component version settled in {state!r}"

    def deploy(merge: str) -> dict:
        return gg.create_deployment(
            targetArn=device_arn,
            deploymentName=ctx.unique_name("sim2real-ggmrg-dep-"),
            components={name: {"componentVersion": "2.1.0", "configurationUpdate": {"merge": merge}}},
            tags={"sim2real": CHECK},
        )

    control = deploy('{"interval": "30"}')["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: _cancel_and_delete(gg, control), "ResourceNotFoundException"))
    assert DEPLOYMENT_ID_FORM.fullmatch(control), f"the control deploymentId is not a lowercase UUID: {control!r}"
    _wait(lambda: _deployment_ids(gg, device_arn), lambda ids: control in ids,
          "the control deployment to list for the target")

    # One break: the closing brace of an otherwise valid object is missing.
    broken = '{"interval": "15", "verbose": true'
    code, message = _refusal(lambda: deploy(broken))
    assert (code, message) == ("ValidationException", f"Error at components/{name}"), (
        f"a merge that is not valid JSON was refused with {(code, message)!r}"
    )

    listed = _deployment_ids(gg, device_arn)
    assert listed == {control}, (
        f"after the refusal the target lists {len(listed)} deployment(s); control listed: {control in listed}"
    )
    latest = gg.get_deployment(deploymentId=control)
    assert latest["isLatestForTarget"] is True, (
        f"the control deployment stopped being latest after a refused create: {latest['isLatestForTarget']!r}"
    )

    fixed = deploy(broken + "}")["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: _cancel_and_delete(gg, fixed), "ResourceNotFoundException"))
    assert DEPLOYMENT_ID_FORM.fullmatch(fixed), f"the corrected deploymentId is not a lowercase UUID: {fixed!r}"
    assert fixed != control, "the corrected create returned the control deployment's id"
    stored = gg.get_deployment(deploymentId=fixed)["components"][name]["configurationUpdate"]["merge"]
    assert json.loads(stored) == {"interval": "15", "verbose": True}, (
        f"the well-formed merge read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

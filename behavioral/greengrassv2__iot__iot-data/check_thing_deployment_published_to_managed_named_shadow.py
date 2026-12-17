"""thing-deployment-published-to-managed-named-shadow."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-deployment-published-to-managed-named-shadow"
GROUP = "cross-service"
SERVICES = ["greengrassv2", "iot", "iot-data"]

_SHADOW = "AWSManagedGreengrassV2Deployment"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 120.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _shadow(data, thing: str):
    """The managed named shadow's document, or None while the thing has none."""
    try:
        body = data.get_thing_shadow(thingName=thing, shadowName=_SHADOW)["payload"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return json.loads(body)


def _recipe(name: str) -> bytes:
    """A Linux component whose lifecycle is empty, so deploying it runs nothing."""
    return json.dumps({
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": "1.0.0",
        "ComponentDescription": "Component whose lifecycle runs no step",
        "ComponentPublisher": "Edge fleet operations",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {}}],
    }).encode()


def _drop_deployment(ggv2, deployment_id: str) -> None:
    """Cancel and delete a deployment; Greengrass then removes any IoT job it ran."""
    try:
        ggv2.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(6):
        try:
            ggv2.delete_deployment(deploymentId=deployment_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A deployment to one core device is published as the desired state of the thing's
    AWSManagedGreengrassV2Deployment named shadow, which did not exist before it.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/ipc-local-shadows.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ggv2 = ctx.client("greengrassv2")

    core = ctx.unique_name("sim2real-xsvc-core-")
    core_arn = iot.create_thing(thingName=core)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=core), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(
        lambda: data.delete_thing_shadow(thingName=core, shadowName=_SHADOW), "ResourceNotFoundException"
    ))

    before = _error(lambda: data.get_thing_shadow(thingName=core, shadowName=_SHADOW))
    assert before == ("ResourceNotFoundException", f"No shadow exists with name: '{_SHADOW}'"), (
        f"reading the managed shadow of a new thing drew {before!r}"
    )

    comp = ctx.unique_name("sim2real-xsvc-comp-")
    comp_arn = ggv2.create_component_version(
        inlineRecipe=_recipe(comp), tags={"sim2real": "ggv2-shadow"}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_component(arn=comp_arn), "ResourceNotFoundException"))
    _wait_for(
        lambda: ggv2.describe_component(arn=comp_arn)["status"]["componentState"],
        lambda s: s == "DEPLOYABLE",
        "component DEPLOYABLE",
    )

    dep_name = ctx.unique_name("sim2real-xsvc-dep-")
    created = ggv2.create_deployment(
        targetArn=core_arn, deploymentName=dep_name,
        components={comp: {"componentVersion": "1.0.0"}}, tags={"sim2real": "ggv2-shadow"},
    )
    dep_id = created["deploymentId"]
    ctx.on_cleanup(lambda: _drop_deployment(ggv2, dep_id))

    doc = _wait_for(lambda: _shadow(data, core), lambda d: d is not None, "the managed shadow")
    desired = doc["state"]["desired"]
    assert sorted(desired) == ["desiredStatus", "fleetConfig"], (
        f"the managed shadow's desired state holds keys {sorted(desired)!r}"
    )
    assert desired["desiredStatus"] == "COMPLETED", (
        f"desired.desiredStatus is {desired['desiredStatus']!r}, expected 'COMPLETED'"
    )
    fleet = json.loads(desired["fleetConfig"])
    assert fleet["deploymentId"] == dep_id, "desired.fleetConfig.deploymentId is not the created deployment's id"
    assert fleet["deploymentName"] == dep_name, (
        f"desired.fleetConfig.deploymentName is {fleet['deploymentName']!r}, expected {dep_name!r}"
    )
    assert fleet["components"] == {comp: {"version": "1.0.0"}}, (
        f"desired.fleetConfig.components is {fleet['components']!r}, expected the component at 1.0.0"
    )
    arn = core_arn.split(":")
    target = f"arn:{arn[1]}:greengrass:{arn[3]}:{arn[4]}:configuration:thing/{core}:1"
    assert fleet["configurationArn"] == target, (
        "desired.fleetConfig.configurationArn is not revision 1 of the thing's configuration"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

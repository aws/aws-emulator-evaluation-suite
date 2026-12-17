"""thing-group-deployment-writes-no-managed-shadow-for-member."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-group-deployment-writes-no-managed-shadow-for-member"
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


def _latency(observe, start: float, budget_s: float = 120.0):
    """``(seconds since start, result)`` once ``observe()`` first returns something truthy."""
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control saw nothing in {budget_s}s")
        time.sleep(1)


def _absent_for(observe, latency_s: float, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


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


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A thing group deployment reaches its member through an IoT job and writes no managed
    deployment shadow for it, while a deployment to a thing directly does write one.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/ipc-local-shadows.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    ggv2 = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-fleet-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": "ggv2-no-shadow"}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    things = {}
    for role in ("member", "direct"):
        name = ctx.unique_name(f"sim2real-xsvc-{role}-")
        things[role] = (name, iot.create_thing(thingName=name)["thingArn"])
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n), "ResourceNotFoundException"))
        ctx.on_cleanup(_teardown(
            lambda n=name: data.delete_thing_shadow(thingName=n, shadowName=_SHADOW),
            "ResourceNotFoundException",
        ))
    member, direct = things["member"][0], things["direct"][0]
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=member)

    comp = ctx.unique_name("sim2real-xsvc-comp-")
    comp_arn = ggv2.create_component_version(
        inlineRecipe=_recipe(comp), tags={"sim2real": "ggv2-no-shadow"}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_component(arn=comp_arn), "ResourceNotFoundException"))
    _wait_for(
        lambda: ggv2.describe_component(arn=comp_arn)["status"]["componentState"],
        lambda s: s == "DEPLOYABLE",
        "component DEPLOYABLE",
    )
    spec = {comp: {"componentVersion": "1.0.0"}}

    to_group = ggv2.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-grp-"),
        components=spec, tags={"sim2real": "ggv2-no-shadow"},
    )
    ctx.on_cleanup(lambda: _drop_deployment(ggv2, to_group["deploymentId"]))
    queued = _wait_for(
        lambda: {s["jobId"]: s["jobExecutionSummary"]["status"]
                 for s in iot.list_job_executions_for_thing(thingName=member)["executionSummaries"]
                 }.get(to_group["iotJobId"]),
        lambda status: status is not None,
        "the member's execution of the group job",
    )
    assert queued == "QUEUED", f"the member's execution of the group job is {queued!r}, expected 'QUEUED'"

    started = time.monotonic()
    to_thing = ggv2.create_deployment(
        targetArn=things["direct"][1], deploymentName=ctx.unique_name("sim2real-xsvc-one-"),
        components=spec, tags={"sim2real": "ggv2-no-shadow"},
    )
    ctx.on_cleanup(lambda: _drop_deployment(ggv2, to_thing["deploymentId"]))
    latency, doc = _latency(lambda: _shadow(data, direct), started)
    fleet = json.loads(doc["state"]["desired"]["fleetConfig"])
    assert fleet["deploymentId"] == to_thing["deploymentId"], (
        "the direct thing's managed shadow carries another deployment's id in desired.fleetConfig"
    )

    seen = _absent_for(lambda: [d for d in [_shadow(data, member)] if d is not None], latency)
    assert seen == [], f"the group member gained a managed deployment shadow: {json.dumps(seen)[:240]!r}"
    last = _shadow(data, member)
    assert last is None, f"the group member's managed deployment shadow appeared: {json.dumps(last)[:240]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

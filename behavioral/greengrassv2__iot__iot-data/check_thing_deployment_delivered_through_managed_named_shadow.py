"""thing-deployment-delivered-through-managed-named-shadow."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-deployment-delivered-through-managed-named-shadow"
GROUP = "deployment-delivery"
SERVICES = ["greengrassv2", "iot", "iot-data"]

_SHADOW = "AWSManagedGreengrassV2Deployment"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _desired(data, thing: str):
    """The managed shadow's desired state, or None while the thing has no such shadow."""
    try:
        payload = data.get_thing_shadow(thingName=thing, shadowName=_SHADOW)["payload"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return json.loads(payload).get("state", {}).get("desired")


def _await(read, label: str, budget_s: float = 90.0):
    """First truthy ``read()``; raise naming ``label`` once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not observed within {budget_s}s")
        time.sleep(2)


def _job_ids_on(iot, thing: str) -> list:
    pages = iot.get_paginator("list_job_executions_for_thing").paginate(thingName=thing)
    return [s["jobId"] for p in pages for s in p["executionSummaries"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment that targets one thing is carried by no IoT job: Greengrass writes it into the
    thing's reserved AWSManagedGreengrassV2Deployment named shadow as the desired fleet configuration.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/ipc-local-shadows.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    data = ctx.client("iot-data")

    core = ctx.unique_name("sim2real-xsvc-ggsh-")
    core_arn = iot.create_thing(thingName=core)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=core), "ResourceNotFoundException"))
    # Deleting a thing leaves its shadows behind, so the managed shadow is removed once the
    # deployment that owns it is gone.
    ctx.on_cleanup(_teardown(
        lambda: data.delete_thing_shadow(thingName=core, shadowName=_SHADOW), "ResourceNotFoundException"
    ))

    name = ctx.unique_name("sim2real-xsvc-ggshd-")
    created = ggv2.create_deployment(targetArn=core_arn, deploymentName=name, tags={"sim2real": CHECK})
    deployment_id = created["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_deployment(deploymentId=deployment_id), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: ggv2.cancel_deployment(deploymentId=deployment_id), "ResourceNotFoundException"))
    assert _UUID.match(deployment_id), f"deploymentId is not a UUID: {deployment_id!r}"

    assert "iotJobId" not in created and "iotJobArn" not in created, (
        f"a single-thing deployment returned IoT job fields: {sorted(k for k in created if k.startswith('iotJob'))!r}"
    )
    desired = _await(lambda: _desired(data, core), f"the {_SHADOW} shadow on the target thing")
    fleet = json.loads(desired["fleetConfig"])
    assert (fleet["deploymentId"], fleet["deploymentName"]) == (deployment_id, name), (
        f"the shadow's fleet configuration names deployment {(fleet['deploymentId'], fleet['deploymentName'])!r}"
    )
    assert fleet["components"] == {}, f"the shadow lists components {fleet['components']!r}; none were deployed"

    named = data.list_named_shadows_for_thing(thingName=core)["results"]
    assert _SHADOW in named, f"ListNamedShadowsForThing returned {named!r} without the managed shadow"
    jobs = _job_ids_on(iot, core)
    assert jobs == [], f"the target thing holds IoT job executions {jobs!r}; none were expected"
    fetched = ggv2.get_deployment(deploymentId=deployment_id)
    assert (fetched["targetArn"], fetched["deploymentStatus"]) == (core_arn, "ACTIVE"), (
        f"GetDeployment reports target/status {(fetched['targetArn'], fetched['deploymentStatus'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""create-thing-arn-targets-deployment-without-iot-job."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-thing-arn-targets-deployment-without-iot-job"
GROUP = "deployment-targeting"
SERVICES = ["greengrassv2", "iot"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float = 90.0, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _withdraw(gg, iot, deployment_id: str) -> None:
    """Cancel the deployment while it is ACTIVE, delete it, then delete a job it left behind."""
    try:
        current = gg.get_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if current["deploymentStatus"] == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _wait_for(
            lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
            lambda status: status == "CANCELED",
            "the deployment reaching CANCELED",
            budget_s=20.0,
        )
    gg.delete_deployment(deploymentId=deployment_id)
    job_id = current.get("iotJobId")
    if job_id is None:
        return
    try:
        status = iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "DELETION_IN_PROGRESS":
        iot.delete_job(jobId=job_id, force=True)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateThing answers the thing's name, ARN and id; a Greengrass deployment to that ARN
    targets it with no IoT job, so the thing's one job execution is its group's deployment.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manage-deployments.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    name = ctx.unique_name("sim2real-xsvc-core-")
    created = iot.create_thing(thingName=name)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=name), "ResourceNotFoundException"))
    assert sorted(k for k in created if k != "ResponseMetadata") == ["thingArn", "thingId", "thingName"], (
        f"CreateThing should answer thingName, thingArn and thingId, got {sorted(created)!r}"
    )
    assert created["thingName"] == name, f"CreateThing echoed {created['thingName']!r} for the requested name"
    arn_parts = created["thingArn"].split(":")
    assert arn_parts[2:5] == ["iot", ctx.region, ctx.account] and arn_parts[5] == f"thing/{name}", (
        f"the thing ARN should be iot:<region>:<account>:thing/<name>; got service/region/resource "
        f"{arn_parts[2]!r}/{arn_parts[3]!r}/{arn_parts[5]!r}"
    )
    assert _UUID.match(created["thingId"]), f"thingId should be a lowercase UUID, got {len(created['thingId'])} chars"

    described = iot.describe_thing(thingName=name)
    assert (described["thingArn"], described["thingId"]) == (created["thingArn"], created["thingId"]), (
        "DescribeThing should report the ARN and id CreateThing answered"
    )

    component = ctx.unique_name("sim2real-xsvc-core-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "1.0.0",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo targeted"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn), "ResourceNotFoundException"))
    _wait_for(
        lambda: gg.describe_component(arn=component_arn)["status"]["componentState"],
        lambda state: state in ("DEPLOYABLE", "FAILED"),
        "the component version becoming deployable",
    )

    group = ctx.unique_name("sim2real-xsvc-core-group-")
    group_arn = iot.create_thing_group(thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}])[
        "thingGroupArn"
    ]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=name)

    direct = gg.create_deployment(
        targetArn=created["thingArn"],
        deploymentName=ctx.unique_name("sim2real-xsvc-core-dep-"),
        components={component: {"componentVersion": "1.0.0"}},
        tags={"sim2real": CHECK},
    )
    direct_id = direct["deploymentId"]
    ctx.on_cleanup(lambda: _withdraw(gg, iot, direct_id))
    via_group = gg.create_deployment(
        targetArn=group_arn,
        deploymentName=ctx.unique_name("sim2real-xsvc-core-gdep-"),
        components={component: {"componentVersion": "1.0.0"}},
        tags={"sim2real": CHECK},
    )
    group_id = via_group["deploymentId"]
    ctx.on_cleanup(lambda: _withdraw(gg, iot, group_id))

    assert "iotJobId" in via_group, f"a thing-group deployment should name its IoT job, got {sorted(via_group)!r}"
    assert "iotJobId" not in direct, f"a deployment to one thing should name no IoT job, got {sorted(direct)!r}"
    group_job = iot.describe_job(jobId=via_group["iotJobId"])["job"]
    assert group_job["targets"] == [group_arn], "the group deployment's job should target the group alone"

    # The group's execution reaching the thing is the barrier: by then any job the direct
    # deployment made for the same thing would be listed beside it.
    executions = _wait_for(
        lambda: _job_ids_for_thing(iot, name),
        lambda ids: via_group["iotJobId"] in ids,
        "the group deployment's job reaching its member thing",
    )
    assert executions == [via_group["iotJobId"]], (
        f"the thing should hold one job execution, the group deployment's; it holds {len(executions)}"
    )

    fetched = gg.get_deployment(deploymentId=direct_id)
    assert fetched["targetArn"] == created["thingArn"], "GetDeployment should keep the thing ARN as its target"
    assert "iotJobId" not in fetched, f"GetDeployment of the direct deployment named a job: {sorted(fetched)!r}"
    assert fetched["deploymentStatus"] == "ACTIVE", f"the direct deployment is {fetched['deploymentStatus']!r}"
    listed = _wait_for(
        lambda: gg.list_deployments(targetArn=created["thingArn"], historyFilter="LATEST_ONLY")["deployments"],
        lambda found: bool(found),
        "the thing ARN listing its deployment",
    )
    assert [d["deploymentId"] for d in listed] == [direct_id], (
        f"the thing ARN should list exactly the direct deployment as latest, got {len(listed)} deployment(s)"
    )


def _job_ids_for_thing(iot, thing: str) -> list[str]:
    ids, token = [], None
    while True:
        page = iot.list_job_executions_for_thing(thingName=thing, **({"nextToken": token} if token else {}))
        ids += [e["jobId"] for e in page["executionSummaries"]]
        token = page.get("nextToken")
        if not token:
            return sorted(ids)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

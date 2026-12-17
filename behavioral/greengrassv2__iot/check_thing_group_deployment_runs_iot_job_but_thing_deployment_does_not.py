"""thing-group-deployment-runs-iot-job-but-thing-deployment-does-not."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-group-deployment-runs-iot-job-but-thing-deployment-does-not"
GROUP = "cross-service"
SERVICES = ["greengrassv2", "iot"]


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


def _hold_empty(observe, latency_s: float, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _executions(iot, thing: str) -> dict:
    """Every job execution IoT lists for ``thing``, keyed by job id."""
    found, token = {}, None
    while True:
        kwargs = {"thingName": thing, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_executions_for_thing(**kwargs)
        for summary in page["executionSummaries"]:
            found[summary["jobId"]] = summary["jobExecutionSummary"]["status"]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment to a thing group runs as a continuous IoT job aimed at that group that queues
    an execution for its member, while a deployment to the member thing itself names no IoT job.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    iot = ctx.client("iot")
    ggv2 = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-fleet-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": "ggv2-job-target"}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    member = ctx.unique_name("sim2real-xsvc-core-")
    member_arn = iot.create_thing(thingName=member)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=member), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=member)

    partition = member_arn.split(":")[1]
    want_thing_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:thing/{member}"
    assert member_arn == want_thing_arn, f"thing ARN {member_arn!r}, expected {want_thing_arn!r}"

    comp = ctx.unique_name("sim2real-xsvc-comp-")
    comp_arn = ggv2.create_component_version(
        inlineRecipe=_recipe(comp), tags={"sim2real": "ggv2-job-target"}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_component(arn=comp_arn), "ResourceNotFoundException"))
    _wait_for(
        lambda: ggv2.describe_component(arn=comp_arn)["status"]["componentState"],
        lambda s: s == "DEPLOYABLE",
        "component DEPLOYABLE",
    )
    components = {comp: {"componentVersion": "1.0.0"}}

    started = time.monotonic()
    to_group = ggv2.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-grp-"),
        components=components, tags={"sim2real": "ggv2-job-target"},
    )
    group_dep, group_job = to_group["deploymentId"], to_group.get("iotJobId")
    ctx.on_cleanup(lambda: _drop_deployment(ggv2, group_dep))

    assert group_job, f"a thing group deployment names no IoT job; response keys {sorted(to_group)!r}"
    want_job_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:job/{group_job}"
    assert to_group.get("iotJobArn") == want_job_arn, (
        f"iotJobArn {to_group.get('iotJobArn')!r}, expected {want_job_arn!r}"
    )
    job = iot.describe_job(jobId=group_job)["job"]
    assert job["jobArn"] == want_job_arn, f"DescribeJob jobArn {job['jobArn']!r}, expected {want_job_arn!r}"
    assert job["targets"] == [group_arn], f"IoT job targets {job['targets']!r}, expected [{group_arn!r}]"
    assert job["targetSelection"] == "CONTINUOUS", (
        f"IoT job targetSelection {job['targetSelection']!r}, expected 'CONTINUOUS'"
    )
    queued = _wait_for(
        lambda: _executions(iot, member).get(group_job),
        lambda s: s is not None,
        "an execution of the group's job listed for its member",
    )
    latency = time.monotonic() - started
    assert queued == "QUEUED", f"the member's execution is {queued!r}, expected 'QUEUED'"

    to_thing = ggv2.create_deployment(
        targetArn=member_arn, deploymentName=ctx.unique_name("sim2real-xsvc-one-"),
        components=components, tags={"sim2real": "ggv2-job-target"},
    )
    thing_dep = to_thing["deploymentId"]
    ctx.on_cleanup(lambda: _drop_deployment(ggv2, thing_dep))

    absent = sorted(k for k in ("iotJobId", "iotJobArn") if k in to_thing)
    assert absent == [], f"a thing deployment named IoT job fields {absent!r}: {to_thing!r}"
    extra = _hold_empty(lambda: [j for j in _executions(iot, member) if j != group_job], latency)
    assert extra == [], (
        f"the member gained executions of {sorted(set(extra))!r} after the thing deployment"
    )
    member_jobs = _executions(iot, member)
    assert member_jobs == {group_job: "QUEUED"}, (
        f"the member lists executions {member_jobs!r}; only the queued group job was expected"
    )
    fetched = ggv2.get_deployment(deploymentId=thing_dep)
    assert fetched["targetArn"] == member_arn, (
        f"GetDeployment targetArn {fetched['targetArn']!r}, expected {member_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

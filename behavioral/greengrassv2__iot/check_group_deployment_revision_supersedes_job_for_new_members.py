"""group-deployment-revision-supersedes-job-for-new-members."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-deployment-revision-supersedes-job-for-new-members"
GROUP = "deployment-revisions"
SERVICES = ["greengrassv2", "iot"]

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


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second deployment to the same thing group replaces the first: the first revision's job
    stops, and a thing that joins the group afterwards is queued only the latest revision's job.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manage-deployments.html
    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    component = ctx.unique_name("sim2real-xsvc-rev-comp-")
    arns = []
    for version in ("1.0.0", "2.0.0"):
        recipe = {
            "RecipeFormatVersion": "2020-01-25",
            "ComponentName": component,
            "ComponentVersion": version,
            "ComponentPublisher": "sim2real",
            "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": f"echo {version}"}}],
        }
        arn = gg.create_component_version(inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK})["arn"]
        ctx.on_cleanup(_teardown(lambda a=arn: gg.delete_component(arn=a), "ResourceNotFoundException"))
        arns.append(arn)
    for arn in arns:
        _wait_for(
            lambda a=arn: gg.describe_component(arn=a)["status"]["componentState"],
            lambda state: state in ("DEPLOYABLE", "FAILED"),
            "the component version becoming deployable",
        )

    group = ctx.unique_name("sim2real-xsvc-rev-group-")
    group_arn = iot.create_thing_group(thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}])[
        "thingGroupArn"
    ]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))

    first = gg.create_deployment(
        targetArn=group_arn,
        deploymentName=ctx.unique_name("sim2real-xsvc-rev-dep-"),
        components={component: {"componentVersion": "1.0.0"}},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda d=first["deploymentId"]: _withdraw(gg, iot, d))
    second = gg.create_deployment(
        targetArn=group_arn,
        deploymentName=ctx.unique_name("sim2real-xsvc-rev-dep-"),
        components={component: {"componentVersion": "2.0.0"}},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda d=second["deploymentId"]: _withdraw(gg, iot, d))

    assert first["iotJobId"] != second["iotJobId"], "each revision should run as its own IoT job"
    first_view = _wait_for(
        lambda: gg.get_deployment(deploymentId=first["deploymentId"]),
        lambda d: d["deploymentStatus"] == "INACTIVE",
        "the replaced revision becoming INACTIVE",
    )
    assert first_view["isLatestForTarget"] is False, "the replaced revision still reads as latest for the group"
    second_view = gg.get_deployment(deploymentId=second["deploymentId"])
    revisions = (first_view["revisionId"], second_view["revisionId"])
    assert revisions == ("1", "2"), f"two deployments to one group should be revisions 1 and 2, got {revisions!r}"
    assert (second_view["deploymentStatus"], second_view["isLatestForTarget"]) == ("ACTIVE", True), (
        f"the new revision should be ACTIVE and latest, got {second_view['deploymentStatus']!r}/"
        f"{second_view['isLatestForTarget']!r}"
    )
    first_job = _wait_for(
        lambda: iot.describe_job(jobId=first["iotJobId"])["job"]["status"],
        lambda status: status == "CANCELED",
        "the replaced revision's job being canceled",
    )
    assert first_job == "CANCELED", f"the replaced revision's job is {first_job!r}"

    member = ctx.unique_name("sim2real-xsvc-rev-core-")
    iot.create_thing(thingName=member)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=member), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=member)
    # The latest revision's execution reaching the member is the barrier for the replaced one.
    executions = _wait_for(
        lambda: _job_ids_for_thing(iot, member),
        lambda ids: second["iotJobId"] in ids,
        "the latest revision's job reaching the new member",
    )
    assert executions == [second["iotJobId"]], (
        f"a member that joins after the replacement should hold only the latest revision's job; "
        f"it holds {len(executions)} execution(s), the replaced one among them: {first['iotJobId'] in executions!r}"
    )
    queued = iot.describe_job_execution(jobId=second["iotJobId"], thingName=member)["execution"]["status"]
    assert queued == "QUEUED", f"the latest revision's execution for the new member is {queued!r}"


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

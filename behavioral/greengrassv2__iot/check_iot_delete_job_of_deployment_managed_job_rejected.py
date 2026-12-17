"""iot-delete-job-of-deployment-managed-job-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-delete-job-of-deployment-managed-job-rejected"
GROUP = "cross-service"
SERVICES = ["greengrassv2", "iot"]


UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _assert_deployment_ids(ctx, created: dict) -> None:
    """CreateDeployment returns UUID deployment and IoT job ids and the job's ARN in this account."""
    for field in ("deploymentId", "iotJobId"):
        value = created[field]
        assert UUID.match(value), (
            f"{field} has shape {re.sub('[0-9a-f]', 'h', value)!r}, expected a lowercase UUID"
        )
    arn = created["iotJobArn"]
    suffix = f":iot:{ctx.region}:{ctx.account}:job/{created['iotJobId']}"
    assert arn.startswith("arn:") and arn.endswith(suffix) and arn.count(":") == 5, (
        "iotJobArn is not the IoT job ARN of iotJobId in this account and Region"
    )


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


def _refusal(fn) -> tuple[str, str]:
    """Call ``fn``; return the refusal's (code, message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _job_gone(iot, job_id: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeJob until the job is gone; return the not-found (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ResourceNotFoundException":
                return err["Code"], err["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"IoT job still present after {budget_s}s, status {status!r}")
        time.sleep(2)


def _retire(gg, iot, deployment_id: str, job_id: str) -> None:
    """Cancel and delete a deployment, then wait until its managed IoT job is gone."""
    for call in (gg.cancel_deployment, gg.delete_deployment):
        try:
            call(deploymentId=deployment_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _job_gone(iot, job_id, 150.0)


def _drop_own_job(iot, job_id: str) -> None:
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _job_gone(iot, job_id, 120.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT refuses DeleteJob on the job a Greengrass deployment manages, and the job stays.

    The same DeleteJob removes a customer's own job on that group; deleting the deployment removes it.
    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-ggdel-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group),
                             "ResourceNotFoundException"))

    own_job = ctx.unique_name("sim2real-xsvc-ggdel-job-")
    iot.create_job(
        jobId=own_job, targets=[group_arn], targetSelection="SNAPSHOT",
        document=json.dumps({"operation": "noop"}), tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_own_job(iot, own_job))

    component = ctx.unique_name("sim2real-xsvc-ggdel-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "3.0.0",
        "ComponentDescription": "Echoes once.",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo once"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn),
                             "ResourceNotFoundException"))

    created = gg.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggdel-dep-"),
        components={component: {"componentVersion": "3.0.0"}}, tags={"sim2real": CHECK},
    )
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda d=deployment_id, j=job_id: _retire(gg, iot, d, j))
    _assert_deployment_ids(ctx, created)

    # Control: the same forced DeleteJob on the customer's own job on the same group succeeds.
    iot.delete_job(jobId=own_job, force=True)
    code, message = _job_gone(iot, own_job, 120.0)
    assert (code, message) == ("ResourceNotFoundException", f"Job {own_job} cannot be found."), (
        f"the deleted own job read answered {(code, message)!r}"
    )

    refused = _refusal(lambda: iot.delete_job(jobId=job_id, force=True))
    assert refused == (
        "InvalidRequestException",
        f"The job {job_id} is fully managed by AWS IoT Greengrass Deployment. Please retry the "
        "operation using management feature provided by AWS IoT Greengrass Deployment.",
    ), f"DeleteJob on the deployment's job answered {refused!r}"

    job = iot.describe_job(jobId=job_id)["job"]
    assert job["status"] == "IN_PROGRESS", (
        f"the deployment's IoT job is {job['status']!r} after the refused delete, expected IN_PROGRESS"
    )
    status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    assert status == "ACTIVE", f"the deployment is {status!r} after the refused job delete, expected ACTIVE"

    gg.cancel_deployment(deploymentId=deployment_id)
    gg.delete_deployment(deploymentId=deployment_id)
    code, message = _job_gone(iot, job_id, 150.0)
    assert (code, message) == ("ResourceNotFoundException", f"Job {job_id} cannot be found."), (
        f"after DeleteDeployment the managed job read answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

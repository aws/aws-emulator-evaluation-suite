"""deployment-job-configuration-reaches-its-iot-job."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-job-configuration-reaches-its-iot-job"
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

ROLLOUT = {
    "exponentialRate": {
        "baseRatePerMinute": 6,
        "incrementFactor": 1.7,
        "rateIncreaseCriteria": {"numberOfNotifiedThings": 4},
    },
    "maximumPerMinute": 35,
}
ABORT = {
    "criteriaList": [
        {"failureType": "TIMED_OUT", "action": "CANCEL", "thresholdPercentage": 12.5,
         "minNumberOfExecutedThings": 3}
    ]
}
TIMEOUT = {"inProgressTimeoutInMinutes": 75}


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
    try:
        gg.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        gg.delete_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _job_gone(iot, job_id, 150.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Greengrass deployment's IoT job configuration and components land on the IoT job it creates.

    Deleting the deployment then removes that IoT job.
    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-ggjob-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group),
                             "ResourceNotFoundException"))

    component = ctx.unique_name("sim2real-xsvc-ggjob-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "2.1.0",
        "ComponentDescription": "Prints a line and exits.",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo ready"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn),
                             "ResourceNotFoundException"))

    deployment_name = ctx.unique_name("sim2real-xsvc-ggjob-dep-")
    created = gg.create_deployment(
        targetArn=group_arn,
        deploymentName=deployment_name,
        components={component: {"componentVersion": "2.1.0"}},
        iotJobConfiguration={"jobExecutionsRolloutConfig": ROLLOUT, "abortConfig": ABORT,
                             "timeoutConfig": TIMEOUT},
        tags={"sim2real": CHECK},
    )
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda d=deployment_id, j=job_id: _retire(gg, iot, d, j))
    _assert_deployment_ids(ctx, created)

    job = iot.describe_job(jobId=job_id)["job"]
    assert job["jobArn"] == created["iotJobArn"], (
        f"IoT job ARN {job['jobArn']!r} differs from the deployment's iotJobArn {created['iotJobArn']!r}"
    )
    assert job["targets"] == [group_arn], f"IoT job targets {job['targets']!r}, expected only the thing group"
    assert job["targetSelection"] == "CONTINUOUS", (
        f"a deployment's IoT job is continuous; got targetSelection {job['targetSelection']!r}"
    )
    assert job["jobExecutionsRolloutConfig"] == ROLLOUT, (
        f"IoT job rollout {job['jobExecutionsRolloutConfig']!r}, expected {ROLLOUT!r}"
    )
    assert job["abortConfig"] == ABORT, f"IoT job abortConfig {job['abortConfig']!r}, expected {ABORT!r}"
    assert job["timeoutConfig"] == TIMEOUT, f"IoT job timeoutConfig {job['timeoutConfig']!r}, expected {TIMEOUT!r}"

    document = json.loads(iot.get_job_document(jobId=job_id)["document"])
    assert document["deploymentId"] == deployment_id, (
        f"job document names deployment {document['deploymentId']!r}, expected the created deployment"
    )
    assert document["deploymentName"] == deployment_name, (
        f"job document deploymentName {document['deploymentName']!r}, expected {deployment_name!r}"
    )
    assert document["components"] == {component: {"version": "2.1.0"}}, (
        f"job document components {document['components']!r}, expected the one component at 2.1.0"
    )

    gg.cancel_deployment(deploymentId=deployment_id)
    gg.delete_deployment(deploymentId=deployment_id)
    code, message = _job_gone(iot, job_id, 150.0)
    assert (code, message) == ("ResourceNotFoundException", f"Job {job_id} cannot be found."), (
        f"after DeleteDeployment the IoT job read answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

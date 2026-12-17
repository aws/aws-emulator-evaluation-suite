"""deployment-job-timeout-above-seven-days-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-job-timeout-above-seven-days-rejected"
GROUP = "cross-service"
SERVICES = ["greengrassv2", "iot"]

LIMIT_MINUTES = 10080
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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
    raise AssertionError(f"the deployment was expected to be refused but was created: {result!r}")


def _job_gone(iot, job_id: str, budget_s: float) -> None:
    """Poll DescribeJob until the job answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deployment whose IoT job timeout exceeds 7 days (10080 min) is refused with IoT's reason.

    No deployment exists for the target after the refusal; the 10080-minute neighbour reaches its job.
    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_IoTJobTimeoutConfig.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-ggtmo-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group),
                             "ResourceNotFoundException"))

    component = ctx.unique_name("sim2real-xsvc-ggtmo-comp-")
    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "1.4.2",
        "ComponentDescription": "Says hello once.",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo hello"}}],
    }
    component_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=component_arn),
                             "ResourceNotFoundException"))
    components = {component: {"componentVersion": "1.4.2"}}

    def _deploy(minutes: int):
        return gg.create_deployment(
            targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggtmo-dep-"),
            components=components, tags={"sim2real": CHECK},
            iotJobConfiguration={"timeoutConfig": {"inProgressTimeoutInMinutes": minutes}},
        )

    code, message = _refusal(lambda: _deploy(LIMIT_MINUTES + 1))
    # The message relays the IoT Jobs refusal, including that downstream request's own id.
    relayed = re.search(r"Request ID: ([^;]+);", message)
    request_id = relayed.group(1) if relayed else ""
    assert UUID.match(request_id), f"the refusal relays no IoT request id: {message!r}"
    assert (code, message) == (
        "ValidationException",
        f"Provide valid timeout value, inProgressTimeoutInMinutes cannot be {LIMIT_MINUTES + 1}. "
        f"(Service: AWSIot; Status Code: 400; Error Code: InvalidRequestException; "
        f"Request ID: {request_id}; Proxy: null)",
    ), f"CreateDeployment with a {LIMIT_MINUTES + 1}-minute job timeout answered {(code, message)!r}"

    listed = gg.list_deployments(targetArn=group_arn, historyFilter="ALL")["deployments"]
    assert listed == [], f"{len(listed)} deployment(s) exist for the target after the refusal"

    created = _deploy(LIMIT_MINUTES)
    ctx.on_cleanup(lambda d=created["deploymentId"], j=created["iotJobId"]: _retire(gg, iot, d, j))
    job = iot.describe_job(jobId=created["iotJobId"])["job"]
    assert job["timeoutConfig"] == {"inProgressTimeoutInMinutes": LIMIT_MINUTES}, (
        f"the IoT job timeoutConfig is {job['timeoutConfig']!r}, expected {LIMIT_MINUTES} minutes"
    )
    assert job["targets"] == [group_arn], f"the IoT job targets {job['targets']!r}, expected the thing group"

    _retire(gg, iot, created["deploymentId"], created["iotJobId"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

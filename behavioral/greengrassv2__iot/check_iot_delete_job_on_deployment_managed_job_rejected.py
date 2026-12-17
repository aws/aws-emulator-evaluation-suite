"""iot-delete-job-on-deployment-managed-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-delete-job-on-deployment-managed-job-rejected"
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


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _job_state(iot, job_id: str) -> str:
    """The job's status, or ``"GONE"`` once IoT no longer finds it."""
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _execution_state(iot, job_id: str, thing: str) -> str:
    """The thing's execution status in the job, or ``"ABSENT"`` before IoT has made one."""
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT refuses DeleteJob on the job a deployment runs, leaving it and its execution in place,
    while it deletes a job made directly; canceling and deleting the deployment ends that job.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/manage-job-cli.html
    """
    iot = ctx.client("iot")
    ggv2 = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-fleet-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": "ggv2-managed-job"}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    member = ctx.unique_name("sim2real-xsvc-core-")
    member_arn = iot.create_thing(thingName=member)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=member), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=member)

    plain = ctx.unique_name("sim2real-xsvc-plain-")
    iot.create_job(
        jobId=plain, targets=[member_arn], targetSelection="SNAPSHOT",
        document=json.dumps({"operation": "noop"}),
        tags=[{"Key": "sim2real", "Value": "ggv2-managed-job"}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_job(jobId=plain, force=True), "ResourceNotFoundException"))
    iot.delete_job(jobId=plain, force=True)
    _wait_for(lambda: _job_state(iot, plain), lambda s: s == "GONE", "a directly made job deleted", 150)

    comp = ctx.unique_name("sim2real-xsvc-comp-")
    comp_arn = ggv2.create_component_version(
        inlineRecipe=_recipe(comp), tags={"sim2real": "ggv2-managed-job"}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_component(arn=comp_arn), "ResourceNotFoundException"))
    _wait_for(
        lambda: ggv2.describe_component(arn=comp_arn)["status"]["componentState"],
        lambda s: s == "DEPLOYABLE",
        "component DEPLOYABLE",
    )
    created = ggv2.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-dep-"),
        components={comp: {"componentVersion": "1.0.0"}}, tags={"sim2real": "ggv2-managed-job"},
    )
    dep_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _drop_deployment(ggv2, dep_id))
    _wait_for(
        lambda: _execution_state(iot, job_id, member),
        lambda s: s == "QUEUED",
        "the member's execution QUEUED",
    )

    code, message = _error(lambda: iot.delete_job(jobId=job_id, force=True))
    assert code == "InvalidRequestException", f"DeleteJob on the deployment's job drew {code!r}"
    assert message.startswith("The job ") and message.endswith(
        " is fully managed by AWS IoT Greengrass Deployment. Please retry the operation using "
        "management feature provided by AWS IoT Greengrass Deployment."
    ), f"DeleteJob on the deployment's job drew the message {message!r}"

    kept = iot.describe_job(jobId=job_id)["job"]["status"]
    assert kept == "IN_PROGRESS", f"after the refused delete the job is {kept!r}, expected 'IN_PROGRESS'"
    still = iot.describe_job_execution(jobId=job_id, thingName=member)["execution"]["status"]
    assert still == "QUEUED", f"after the refused delete the execution is {still!r}, expected 'QUEUED'"

    ggv2.cancel_deployment(deploymentId=dep_id)
    ended = _wait_for(lambda: _job_state(iot, job_id), lambda s: s == "CANCELED", "job CANCELED")
    assert ended == "CANCELED", f"canceling the deployment left its job {ended!r}"
    dropped = _wait_for(
        lambda: _execution_state(iot, job_id, member),
        lambda s: s == "CANCELED",
        "the member's execution CANCELED",
    )
    assert dropped == "CANCELED", f"the member's execution is {dropped!r} after the cancel"

    found = ggv2.get_deployment(deploymentId=dep_id)["deploymentId"]
    assert found == dep_id, "GetDeployment before the delete returned another deployment's id"
    ggv2.delete_deployment(deploymentId=dep_id)
    gone = _wait_for(lambda: _job_state(iot, job_id), lambda s: s == "GONE", "job removed", 150)
    assert gone == "GONE", f"deleting the deployment left its job {gone!r}"
    lost = _error(lambda: ggv2.get_deployment(deploymentId=dep_id))
    assert lost == ("ResourceNotFoundException", "Deployment not found"), (
        f"GetDeployment after the delete drew {lost!r}"
    )
    code, message = _error(lambda: iot.describe_job_execution(jobId=job_id, thingName=member))
    assert code == "ResourceNotFoundException", f"DescribeJobExecution after the delete drew {code!r}"
    assert message.startswith("Job execution cannot be found as the Job ") and message.endswith(
        " does not exist."
    ), f"DescribeJobExecution after the delete drew the message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

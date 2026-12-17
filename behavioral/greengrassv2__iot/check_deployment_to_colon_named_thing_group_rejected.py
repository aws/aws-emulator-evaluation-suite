"""deployment-to-colon-named-thing-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-to-colon-named-thing-group-rejected"
GROUP = "greengrass-targets"
SERVICES = ["greengrassv2", "iot"]
REFUSAL = (
    "targetArn is invalid: {target}. Please note that we currently do not support `:` in the "
    "Greengrass core device name or the Iot thing group name{target}"
)
TARGET_SHAPE = re.compile(r"arn:[a-z-]+:iot:[a-z0-9-]+:[0-9]{12}:thinggroup/[A-Za-z0-9:_-]+")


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


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, Error.Code, Error.Message) of the refusal ``fn`` raises; success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {result!r}")


def _retire_deployment(gg, deployment_id: str) -> None:
    """Cancels then deletes a deployment, waiting out the cancel before the delete is accepted."""
    _teardown(lambda: gg.cancel_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    pause = 1.0
    for _ in range(8):
        try:
            gg.delete_deployment(deploymentId=deployment_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    gg.delete_deployment(deploymentId=deployment_id)


def _deployment_targets(gg) -> list[str]:
    """The targetArn of every deployment in the account and Region, all revisions included."""
    pages = gg.get_paginator("list_deployments").paginate(historyFilter="ALL")
    return [d["targetArn"] for page in pages for d in page["deployments"]]


def _job_targets(iot, job_id: str) -> list[str]:
    """The IoT job's targets, polled until the job Greengrass started is readable."""
    pause = 1.0
    for _ in range(10):
        try:
            return iot.describe_job(jobId=job_id)["job"]["targets"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 2.0)
    return iot.describe_job(jobId=job_id)["job"]["targets"]


def _group_job_ids(iot, group_name: str, wanted: str | None = None) -> list[str]:
    """Ids of every IoT job targeting the named group, polled until ``wanted`` lists when given."""
    pause = 1.0
    for _ in range(10):
        pages = iot.get_paginator("list_jobs").paginate(thingGroupName=group_name)
        ids = [j["jobId"] for page in pages for j in page["jobs"]]
        if wanted is None or wanted in ids:
            return ids
        time.sleep(pause)
        pause = min(pause * 2, 4.0)
    return ids


def _assert_refused(got: tuple[int, str, str], want: tuple[int, str, str]) -> None:
    """The refusal, its target ARN reduced to its shape, equals the expected one."""
    assert got == want, f"the request answered {got!r}, expected {want!r}"


def _shaped(answer: tuple[int, str, str]) -> tuple[int, str, str]:
    """The refusal with each thing group ARN in its message replaced by ``{target}``."""
    status, code, message = answer
    return status, code, TARGET_SHAPE.sub("{target}", message)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT stores a thing group whose name holds a colon, but Greengrass refuses to deploy to it,
    creating neither a deployment nor an IoT job, while a colon-free group deploys normally.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    suffix = ctx.unique_name("sim2real-xsvc-")
    plain_group = f"{suffix}-fleet"
    colon_group = f"{suffix}:fleet"
    component = f"{suffix}-cmp"

    plain_arn = iot.create_thing_group(
        thingGroupName=plain_group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=plain_group),
                             "ResourceNotFoundException"))
    colon_arn = iot.create_thing_group(
        thingGroupName=colon_group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=colon_group),
                             "ResourceNotFoundException"))

    stored = iot.describe_thing_group(thingGroupName=colon_group)
    assert stored["thingGroupName"] == colon_group, (
        f"IoT read back the colon-bearing group as {stored['thingGroupName']!r}"
    )
    assert stored["thingGroupArn"] == colon_arn, (
        f"the group's ARN read back differs from the one CreateThingGroup returned: {stored['thingGroupArn']!r}"
    )

    recipe = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": component,
        "ComponentVersion": "1.0.0",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"Run": "echo fleet-ready"}}],
    }
    version_arn = gg.create_component_version(
        inlineRecipe=json.dumps(recipe).encode(), tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: gg.delete_component(arn=version_arn), "ResourceNotFoundException"))
    components = {component: {"componentVersion": "1.0.0"}}

    # Positive control: the same request against the colon-free group is accepted.
    accepted = gg.create_deployment(
        targetArn=plain_arn, deploymentName=f"{suffix}-ok", components=components,
        tags={"sim2real": CHECK},
    )
    good_id = accepted["deploymentId"]
    ctx.on_cleanup(lambda: _retire_deployment(gg, good_id))
    good = gg.get_deployment(deploymentId=good_id)
    assert good["targetArn"] == plain_arn, f"the accepted deployment targets {good['targetArn']!r}"
    assert good["deploymentStatus"] == "ACTIVE", (
        f"the accepted deployment is {good['deploymentStatus']!r}, expected 'ACTIVE'"
    )
    job_targets = _job_targets(iot, good["iotJobId"])
    assert job_targets == [plain_arn], (
        f"the accepted deployment's IoT job targets {job_targets!r}, expected only its thing group"
    )

    want = (400, "ValidationException", REFUSAL)
    _assert_refused(_shaped(_refusal(lambda: gg.create_deployment(
        targetArn=colon_arn, deploymentName=f"{suffix}-colon", components=components,
        tags={"sim2real": CHECK},
    ))), want)

    # Listing by the colon-bearing target is refused with the same rule.
    _assert_refused(_shaped(_refusal(lambda: gg.list_deployments(targetArn=colon_arn))), want)

    # IoT lists the accepted deployment's job under its group and no job under the refused one.
    plain_jobs = _group_job_ids(iot, plain_group, good["iotJobId"])
    assert plain_jobs == [good["iotJobId"]], (
        f"IoT lists {plain_jobs!r} for the colon-free group, expected only the deployment's job"
    )
    colon_jobs = _group_job_ids(iot, colon_group)
    assert colon_jobs == [], f"IoT lists job(s) {colon_jobs!r} for the refused colon-named group"
    targets = _deployment_targets(gg)
    assert colon_arn not in targets, (
        f"a deployment for the refused group exists among {len(targets)} listed deployment(s)"
    )
    assert targets.count(plain_arn) == 1, (
        f"the colon-free group carries {targets.count(plain_arn)} deployment(s), expected 1"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

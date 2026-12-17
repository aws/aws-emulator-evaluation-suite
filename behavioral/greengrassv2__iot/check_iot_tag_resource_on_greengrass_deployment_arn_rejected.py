"""iot-tag-resource-on-greengrass-deployment-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-tag-resource-on-greengrass-deployment-arn-rejected"
GROUP = "tagging"
SERVICES = ["greengrassv2", "iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_deployment(gg, dep_id: str) -> None:
    """Cancels, then deletes, the deployment; delete is refused while it is still active."""
    gg.cancel_deployment(deploymentId=dep_id)
    wait = 1.0
    for attempt in range(8):
        try:
            gg.delete_deployment(deploymentId=dep_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ConflictException", "ValidationException") or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused ``call``; an unexpected success raises naming the answer."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _iot_tags(iot, arn: str) -> dict:
    pages = iot.get_paginator("list_tags_for_resource").paginate(resourceArn=arn)
    return {t["Key"]: t["Value"] for page in pages for t in page["tags"]}


def _until(cond, what: str) -> None:
    """Polls ``cond()`` for up to a minute while a tag write becomes readable."""
    deadline = time.monotonic() + 60
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT TagResource refuses a Greengrass deployment ARN as an invalid ARN and the deployment's
    tags stay as they were, while the same call on the deployment's own IoT job ARN is accepted.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/tag-resources.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-ggarn-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group),
                             "ResourceNotFoundException"))
    dep = gg.create_deployment(targetArn=group_arn, deploymentName=group, tags={"sim2real": CHECK})
    dep_id, job_arn = dep["deploymentId"], dep["iotJobArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_deployment(gg, dep_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", dep_id), (
        f"CreateDeployment returned a deploymentId that is not a UUID ({len(dep_id)} chars)"
    )
    job_shape = rf"arn:aws[^:]*:iot:{re.escape(ctx.region)}:{ctx.account}:job/[^/]+"
    assert re.fullmatch(job_shape, job_arn), (
        "CreateDeployment returned an iotJobArn not shaped arn:<partition>:iot:<region>:<account>:job/<id>"
    )
    prefix = job_arn.split(":iot:")[0]
    dep_arn = f"{prefix}:greengrass:{ctx.region}:{ctx.account}:deployments:{dep_id}"
    owner = [{"Key": "owner", "Value": "team-red"}]
    _until(lambda: gg.list_tags_for_resource(resourceArn=dep_arn)["tags"] == {"sim2real": CHECK},
           "the new deployment's tags to read back")

    iot.tag_resource(resourceArn=job_arn, tags=owner)
    _until(lambda: _iot_tags(iot, job_arn).get("owner") == "team-red",
           "IoT TagResource on the deployment's IoT job to read back owner=team-red")

    got = _refusal(lambda: iot.tag_resource(resourceArn=dep_arn, tags=owner))
    assert got == ("InvalidRequestException", "Invalid arn in request"), (
        f"IoT TagResource on a Greengrass deployment ARN answered {got!r}"
    )

    # A later Greengrass tag write that reads back bounds the refused write's absence.
    gg.tag_resource(resourceArn=dep_arn, tags={"tier": "edge"})
    _until(lambda: gg.list_tags_for_resource(resourceArn=dep_arn)["tags"].get("tier") == "edge",
           "Greengrass TagResource on the deployment to read back tier=edge")
    dep_tags = gg.list_tags_for_resource(resourceArn=dep_arn)["tags"]
    assert dep_tags == {"sim2real": CHECK, "tier": "edge"}, (
        f"after the refused IoT call the deployment's tags are {dep_tags!r}, "
        "expected sim2real and tier only, with no owner key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

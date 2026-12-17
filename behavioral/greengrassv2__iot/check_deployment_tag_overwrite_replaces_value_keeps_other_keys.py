"""deployment-tag-overwrite-replaces-value-keeps-other-keys."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-tag-overwrite-replaces-value-keeps-other-keys"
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


def _settle(read, want, what: str):
    """Polls ``read()`` until it equals ``want``, since a tag write may take a moment to read back."""
    deadline = time.monotonic() + 60
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} read {got!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource on a deployment replaces an existing key's value, keeps its other keys and takes
    an empty value, while the IoT job behind it keeps its own tags under the same key untouched.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/tag-resources.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-ggtag-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group),
                             "ResourceNotFoundException"))

    initial = {"sim2real": CHECK, "owner": "team-red", "tier": "edge"}
    dep = gg.create_deployment(targetArn=group_arn, deploymentName=group, tags=initial)
    dep_id, job_arn = dep["deploymentId"], dep["iotJobArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_deployment(gg, dep_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", dep_id), (
        f"the new deployment's id is not a UUID ({len(dep_id)} chars)"
    )
    assert re.fullmatch(rf"arn:aws[^:]*:iot:{re.escape(ctx.region)}:{ctx.account}:job/[^/]+", job_arn), (
        "the new deployment's iotJobArn is not an IoT job ARN in this Region and account"
    )
    prefix = job_arn.split(":iot:")[0]
    dep_arn = f"{prefix}:greengrass:{ctx.region}:{ctx.account}:deployments:{dep_id}"

    def dep_tags():
        return gg.list_tags_for_resource(resourceArn=dep_arn)["tags"]

    def job_tags():
        pages = iot.get_paginator("list_tags_for_resource").paginate(resourceArn=job_arn)
        return {t["Key"]: t["Value"] for page in pages for t in page["tags"]}

    _settle(dep_tags, initial, "the new deployment's tags")

    iot.tag_resource(resourceArn=job_arn, tags=[{"Key": "owner", "Value": "job-side"}])
    _settle(job_tags, {"owner": "job-side"}, "the IoT job's tags after IoT TagResource")

    gg.tag_resource(resourceArn=dep_arn, tags={"owner": "team-blue"})
    overwritten = {"sim2real": CHECK, "owner": "team-blue", "tier": "edge"}
    _settle(dep_tags, overwritten, "the deployment's tags after re-tagging owner")
    described = gg.get_deployment(deploymentId=dep_id)["tags"]
    assert described == overwritten, (
        f"GetDeployment's tags are {described!r}, ListTagsForResource's are {overwritten!r}"
    )

    gg.tag_resource(resourceArn=dep_arn, tags={"tier": ""})
    emptied = {"sim2real": CHECK, "owner": "team-blue", "tier": ""}
    _settle(dep_tags, emptied, "the deployment's tags after setting tier to an empty value")

    job_final = job_tags()
    assert job_final == {"owner": "job-side"}, (
        f"the IoT job's tags became {job_final!r} after the deployment was re-tagged; "
        "expected its own owner=job-side only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

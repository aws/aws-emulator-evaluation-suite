"""register-task-definition-mount-point-without-container-path-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-mount-point-without-container-path-rejected"
GROUP = "task-definitions"
SERVICES = ["ecs"]

# AWS-published base image pinned by digest; no task is started from it here.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_VOLUME = "workspace"
_MOUNT_AT = "/mnt/workspace"
_NO_PATH = "containerPath should not be null or empty."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _revisions(ecs, family: str) -> list[str]:
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family)
    arns = [a for page in pages for a in page["taskDefinitionArns"]]
    # familyPrefix matches by prefix; keep only this exact family.
    return [a for a in arns if a.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family]


def _retire(ecs, arn: str):
    def undo() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn])["failures"]
        if failures:
            raise AssertionError(f"deleting the task definition failed: {failures!r}")

    return undo


def _container(mount: dict) -> dict:
    return {
        "name": "worker",
        "image": _IMAGE,
        "memory": 128,
        "essential": True,
        "mountPoints": [mount],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A mount point with a missing or empty containerPath is refused and stores no revision, so
    the first accepted registration of the family is still revision 1 and keeps its mount.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecs-mnt-")
    volumes = [{"name": _VOLUME}]
    tag_list = [{"key": "sim2real", "value": CHECK}]

    missing = _refusal(lambda: ecs.register_task_definition(
        family=family, volumes=volumes, tags=tag_list,
        containerDefinitions=[_container({"sourceVolume": _VOLUME})],
    ))
    assert missing == ("ClientException", _NO_PATH), (
        f"a mount point without containerPath gave {missing!r}, expected ClientException {_NO_PATH!r}"
    )
    empty = _refusal(lambda: ecs.register_task_definition(
        family=family, volumes=volumes, tags=tag_list,
        containerDefinitions=[_container({"sourceVolume": _VOLUME, "containerPath": ""})],
    ))
    assert empty == ("ClientException", _NO_PATH), (
        f"a mount point with an empty containerPath gave {empty!r}, expected ClientException "
        f"{_NO_PATH!r}"
    )
    stored = _revisions(ecs, family)
    assert stored == [], f"the refused registrations stored {len(stored)} revision(s) of the family"

    accepted = ecs.register_task_definition(
        family=family, volumes=volumes, tags=tag_list,
        containerDefinitions=[_container(
            {"sourceVolume": _VOLUME, "containerPath": _MOUNT_AT, "readOnly": True}
        )],
    )["taskDefinition"]
    arn = accepted["taskDefinitionArn"]
    ctx.on_cleanup(_retire(ecs, arn))
    form = (rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:"
            rf"task-definition/{re.escape(family)}:1")
    assert re.fullmatch(form, arn), f"the accepted task definition ARN is {arn!r}, expected {form!r}"
    assert accepted["revision"] == 1, (
        f"the first accepted registration is revision {accepted['revision']!r}, expected 1: a "
        "refused registration must not consume a revision"
    )

    read = ecs.describe_task_definition(taskDefinition=f"{family}:1")["taskDefinition"]
    mounts = read["containerDefinitions"][0].get("mountPoints")
    assert mounts == [{"sourceVolume": _VOLUME, "containerPath": _MOUNT_AT, "readOnly": True}], (
        f"the stored mount points are {mounts!r}, expected {_VOLUME!r} at {_MOUNT_AT!r} read-only"
    )
    names = [v["name"] for v in read["volumes"]]
    assert names == [_VOLUME], f"the stored volume names are {names!r}, expected only {_VOLUME!r}"

    deadline = time.monotonic() + 60
    while True:
        listed = _revisions(ecs, family)
        if listed == [arn] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == [arn], (
        f"the family lists {len(listed)} revision(s), expected exactly the accepted revision 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

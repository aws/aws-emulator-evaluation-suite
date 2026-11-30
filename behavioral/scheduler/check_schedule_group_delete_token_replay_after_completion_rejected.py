"""schedule-group-delete-token-replay-after-completion-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-group-delete-token-replay-after-completion-rejected"
GROUP = "idempotency"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes mean the group is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` raises; a success fails the check, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _until_group_gone(sch, name: str) -> None:
    """Poll GetScheduleGroup until not-found: a deleted group passes through DELETING first."""
    for _ in range(25):
        try:
            sch.get_schedule_group(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schedule group {name!r} was still readable 50 s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a group's deletion completes, replaying DeleteScheduleGroup with its ClientToken is
    refused as not found, and against a re-created group of that Name the token deletes it again.
    """
    sch = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-grp-dtok-")
    token = ctx.unique_name("dtok-")
    group_tags = [{"Key": "sim2real", "Value": CHECK}]
    missing = ("ResourceNotFoundException", f"Schedule group {name} does not exist.")

    sch.create_schedule_group(Name=name, Tags=group_tags)
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule_group(Name=name), "ResourceNotFoundException")
    )
    sch.delete_schedule_group(Name=name, ClientToken=token)
    _until_group_gone(sch, name)

    replay = _refusal(lambda: sch.delete_schedule_group(Name=name, ClientToken=token))
    assert replay == missing, f"replaying the completed delete's token answered {replay!r}"
    fresh = _refusal(
        lambda: sch.delete_schedule_group(Name=name, ClientToken=ctx.unique_name("dtok-"))
    )
    assert fresh == missing, f"a delete with a new token answered {fresh!r}"

    # A new group under the same Name is not shielded by the spent token: the replay deletes it.
    recreated = sch.create_schedule_group(Name=name, Tags=group_tags)
    assert sch.get_schedule_group(Name=name)["State"] == "ACTIVE", "the re-created group is not ACTIVE"
    sch.delete_schedule_group(Name=name, ClientToken=token)
    _until_group_gone(sch, name)
    listed = [
        g["Arn"]
        for page in sch.get_paginator("list_schedule_groups").paginate(NamePrefix=name)
        for g in page["ScheduleGroups"]
    ]
    assert recreated["ScheduleGroupArn"] not in listed, (
        f"ListScheduleGroups still lists the re-created group after the token replay: {listed!r}"
    )
    tagged = _refusal(lambda: sch.list_tags_for_resource(ResourceArn=recreated["ScheduleGroupArn"]))
    assert tagged == missing, f"ListTagsForResource on the deleted group answered {tagged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

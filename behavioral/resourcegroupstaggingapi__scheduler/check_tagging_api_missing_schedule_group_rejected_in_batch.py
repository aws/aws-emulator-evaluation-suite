"""tagging-api-missing-schedule-group-rejected-in-batch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tagging-api-missing-schedule-group-rejected-in-batch"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "scheduler"]

_KEY = "sim2real-owner"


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
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _scheduler_tags(sched, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in sched.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One TagResources batch naming a live and a never-created schedule group tags the live one
    and fails only the missing one, with Scheduler's own not-found code, status and message.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    rgt = ctx.client("resourcegroupstaggingapi")
    sched = ctx.client("scheduler")
    value = ctx.unique_name("owner-")

    live_name = ctx.unique_name("sim2real-xsvc-sg-")
    live_arn = sched.create_schedule_group(
        Name=live_name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(
        _teardown(lambda: sched.delete_schedule_group(Name=live_name), "ResourceNotFoundException")
    )

    missing_name = ctx.unique_name("sim2real-xsvc-sg-")
    # Same ARN form as the live group, differing only in the name that was never created.
    missing_arn = live_arn[: -len(live_name)] + missing_name
    ctx.on_cleanup(
        _teardown(lambda: sched.delete_schedule_group(Name=missing_name), "ResourceNotFoundException")
    )

    failed = rgt.tag_resources(ResourceARNList=[live_arn, missing_arn], Tags={_KEY: value})[
        "FailedResourcesMap"
    ]
    assert list(failed) == [missing_arn], (
        f"expected exactly the missing group to fail; failures were keyed by {len(failed)} ARN(s), "
        f"live included: {live_arn in failed!r}"
    )
    entry = failed[missing_arn]
    assert set(entry) == {"StatusCode", "ErrorCode", "ErrorMessage"}, (
        f"the failure entry carries fields {sorted(entry)!r}"
    )
    assert (entry["StatusCode"], entry["ErrorCode"]) == (404, "ResourceNotFoundException"), (
        f"the missing group failed with status {entry['StatusCode']!r}, code {entry['ErrorCode']!r}"
    )
    batch_msg = entry["ErrorMessage"]
    assert batch_msg.startswith("Schedule group ") and batch_msg.endswith(" does not exist."), (
        f"the batch failure message reads {batch_msg!r}"
    )
    assert missing_name in batch_msg, "the batch failure message should name the missing group"

    code, msg = _refusal(lambda: sched.get_schedule_group(Name=missing_name))
    assert code == "ResourceNotFoundException", (
        f"the failed batch entry must not have created the group; GetScheduleGroup gave {code!r}"
    )
    assert msg.startswith("Schedule group ") and msg.endswith(" does not exist."), (
        f"GetScheduleGroup on the missing group answered {msg!r}"
    )
    assert missing_name in msg, "GetScheduleGroup's not-found message should name the group"

    deadline = time.monotonic() + 120
    while True:
        seen = _scheduler_tags(sched, live_arn)
        if _KEY in seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == {"sim2real": CHECK, _KEY: value}, (
        f"the live group in the same batch should carry the new tag; Scheduler reports {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

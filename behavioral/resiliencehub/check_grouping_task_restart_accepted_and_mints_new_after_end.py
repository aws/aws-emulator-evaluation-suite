"""grouping-task-restart-accepted-and-mints-new-after-end."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grouping-task-restart-accepted-and-mints-new-after-end"
GROUP = "grouping-recommendations"
SERVICES = ["resiliencehub"]

_STATUSES = ("Pending", "InProgress", "Failed", "Success")
_RUNNING = ("Pending", "InProgress")


def _remove_app(rh, app_arn: str) -> None:
    """Force-delete the app; an app already gone is the only tolerated refusal."""
    try:
        rh.delete_app(appArn=app_arn, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _task_id(answer: dict, where: str) -> str:
    """Return the answer's groupingId after checking its modelled shape (a 1-255 char string)."""
    value = answer["groupingId"]
    assert isinstance(value, str) and 1 <= len(value) <= 255, (
        f"{where}: groupingId is not a 1-255 character string "
        f"(type {type(value).__name__}, length {len(value) if isinstance(value, str) else '-'})"
    )
    assert answer["status"] in _STATUSES, (
        f"{where}: status {answer['status']!r} is not one of {_STATUSES}"
    )
    return value


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settle(rh, app_arn: str, grouping_id: str, budget_s: float, cap_s: float) -> str:
    """Poll one grouping task until it leaves Pending/InProgress; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        task = rh.describe_resource_grouping_recommendation_task(
            appArn=app_arn, groupingId=grouping_id
        )
        assert task["groupingId"] == grouping_id, (
            "describing one task by its groupingId answered with a different groupingId"
        )
        if task["status"] not in _RUNNING:
            return task["status"]
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"grouping task still {task['status']!r}: the run budget ended first; "
                    "not graded"
                )
            raise AssertionError(
                f"grouping task still {task['status']!r} after {budget_s:.0f}s of polling"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A grouping task started again right after a start is accepted rather than refused as a
    conflict, and once the task has ended a new start mints a fresh task while the finished one
    stays readable by its id and describing without an id returns the newest.
    """
    rh = ctx.client("resiliencehub")
    app_arn = rh.create_app(
        name=ctx.unique_name("rh-regroup"), tags={"purpose": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(lambda arn=app_arn: _remove_app(rh, arn))

    first = rh.start_resource_grouping_recommendation_task(appArn=app_arn)
    again = rh.start_resource_grouping_recommendation_task(appArn=app_arn)
    assert (first["appArn"], again["appArn"]) == (app_arn, app_arn), (
        "a start answered for a different app ARN"
    )
    first_id = _task_id(first, "first start")
    again_id = _task_id(again, "start issued right after the first")

    for tid in dict.fromkeys((first_id, again_id)):
        final = _settle(rh, app_arn, tid, _budget_s(ctx, 240.0, 90), 240.0)
        assert final == "Success", f"a grouping task on an empty app ended {final!r}"

    latest = rh.describe_resource_grouping_recommendation_task(appArn=app_arn)
    assert (latest["groupingId"], latest["status"]) == (again_id, "Success"), (
        "describing without a groupingId should return the latest started task as Success; got "
        f"status {latest['status']!r}, latest task: {latest['groupingId'] == again_id}"
    )

    recs = rh.list_resource_grouping_recommendations(appArn=app_arn)["groupingRecommendations"]
    assert recs == [], f"an app with no resources produced {len(recs)} grouping recommendation(s)"

    fresh = rh.start_resource_grouping_recommendation_task(appArn=app_arn)
    fresh_id = _task_id(fresh, "start after the task ended")
    assert fresh_id not in (first_id, again_id), (
        "a start after the task had ended returned an ended task instead of minting a new one"
    )
    # The app is deleted at the end; let its own task finish first.
    fresh_final = _settle(rh, app_arn, fresh_id, _budget_s(ctx, 240.0, 60), 240.0)
    assert fresh_final == "Success", f"the newer grouping task ended {fresh_final!r}"

    kept = rh.describe_resource_grouping_recommendation_task(appArn=app_arn, groupingId=again_id)
    assert (kept["groupingId"], kept["status"]) == (again_id, "Success"), (
        f"the finished task read back as {kept['status']!r} once a newer task existed; "
        f"same task: {kept['groupingId'] == again_id}"
    )
    newest = rh.describe_resource_grouping_recommendation_task(appArn=app_arn)
    assert newest["groupingId"] == fresh_id, (
        "describing without a groupingId did not return the newest task"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

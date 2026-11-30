"""grouping-task-for-deleted-app-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grouping-task-for-deleted-app-rejected"
GROUP = "grouping-recommendations"
SERVICES = ["resiliencehub"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_app(rh, arn: str) -> None:
    """Delete the application; only its own not-found code means it is already gone."""
    try:
        rh.delete_app(appArn=arn, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _until(read, done, what: str, budget_s: float, cap_s: float | None = None):
    """Call ``read`` until ``done(result)`` holds; raise naming ``what`` if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(f"{what} not reached: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s: last read {result!r}")
        time.sleep(2)


def _app_gone(rh, arn: str) -> bool:
    try:
        rh.describe_app(appArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grouping recommendation task runs to Success for a live application, and once that
    application is deleted the same request, and listing its recommendations, are refused as not found.
    """
    rh = ctx.client("resiliencehub")
    app = rh.create_app(
        name=ctx.unique_name("sim2real-behav-rhg-"),
        tags={"sim2real": CHECK},
    )["app"]
    arn = app["appArn"]
    app_arn_shape = rf"arn:aws:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/{_UUID}"
    assert re.fullmatch(app_arn_shape, arn), f"a new application's ARN has the wrong shape: {arn!r}"
    ctx.on_cleanup(lambda a=arn: _delete_app(rh, a))
    app_id = arn.rsplit("/", 1)[1]

    started = rh.start_resource_grouping_recommendation_task(appArn=arn)
    assert started["appArn"] == arn, f"the task names another application: {started['appArn']!r}"
    grouping_id = started["groupingId"]
    assert re.fullmatch(_UUID, grouping_id), f"the grouping id is not a UUID: {grouping_id!r}"
    task = _until(
        lambda: rh.describe_resource_grouping_recommendation_task(appArn=arn, groupingId=grouping_id),
        lambda r: r["status"] in ("Success", "Failed"),
        "a terminal grouping task status",
        _budget_s(ctx, 300.0, 90),
        300.0,
    )
    assert task["status"] == "Success", f"the control task on a live application ended {task!r}"
    recs = rh.list_resource_grouping_recommendations(appArn=arn)["groupingRecommendations"]
    assert recs == [], f"an application with no resources got recommendations: {recs!r}"

    rh.delete_app(appArn=arn, forceDelete=True)
    _until(
        lambda: _app_gone(rh, arn), bool, "the application gone", _budget_s(ctx, 300.0, 30), 300.0
    )

    stable = "App not found for appArn arn:aws:resiliencehub:"
    tail = f"{ctx.region}:{ctx.account}:app/{app_id}"
    code, message = _refusal(lambda: rh.start_resource_grouping_recommendation_task(appArn=arn))
    assert code == "ResourceNotFoundException", (
        f"a grouping task for the deleted application was refused with {code!r}: {message!r}"
    )
    assert message.startswith(stable) and message.endswith(tail), (
        f"the grouping task refusal does not name the deleted application: {message!r}"
    )
    code, message = _refusal(lambda: rh.list_resource_grouping_recommendations(appArn=arn))
    assert code == "ResourceNotFoundException", (
        f"listing recommendations for the deleted application was refused with {code!r}: {message!r}"
    )
    assert message.startswith(stable) and message.endswith(tail), (
        f"the listing refusal does not name the deleted application: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

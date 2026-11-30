"""grouping-task-on-deleted-app-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grouping-task-on-deleted-app-rejected"
GROUP = "grouping-recommendations"
SERVICES = ["resiliencehub"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with keys {sorted(answer)!r}")


def _remove_app(rh, app_arn: str) -> None:
    """Force-delete the app; an app already gone is the only tolerated refusal."""
    try:
        rh.delete_app(appArn=app_arn, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _poll(read, done, what: str, budget_s: float, cap_s: float | None = None):
    """Call ``read`` until ``done(result)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(f"{what} did not happen: the run budget ended first; not graded")
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {result!r}")
        time.sleep(2)


def _app_state(rh, app_arn: str) -> str:
    try:
        return rh.describe_app(appArn=app_arn)["app"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "gone"
        raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A grouping task runs on a live app, and once the app is deleted starting, describing
    and listing grouping work for it are refused as an unknown app.
    """
    rh = ctx.client("resiliencehub")
    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-grpdead"), tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(lambda arn=app_arn: _remove_app(rh, arn))

    started = rh.start_resource_grouping_recommendation_task(appArn=app_arn)
    task_id = started["groupingId"]
    assert isinstance(task_id, str) and 1 <= len(task_id) <= 255, (
        f"the start returned a groupingId that is not a 1-255 character string "
        f"(type {type(task_id).__name__})"
    )
    ended = _poll(
        lambda: rh.describe_resource_grouping_recommendation_task(
            appArn=app_arn, groupingId=task_id
        )["status"],
        lambda s: s not in ("Pending", "InProgress"),
        "the live app's grouping task ending",
        _budget_s(ctx, 240.0, 90),
        240.0,
    )
    assert ended == "Success", f"the grouping task on the live app ended {ended!r}"
    latest = rh.describe_resource_grouping_recommendation_task(appArn=app_arn)
    assert (latest["groupingId"], latest["status"]) == (task_id, "Success"), (
        "describing the live app's latest grouping task without a groupingId gave status "
        f"{latest['status']!r}, same task: {latest['groupingId'] == task_id}"
    )
    listed = rh.list_resource_grouping_recommendations(appArn=app_arn)
    assert listed["groupingRecommendations"] == [], (
        f"an app with no resources listed {len(listed['groupingRecommendations'])} recommendation(s)"
    )

    rh.delete_app(appArn=app_arn, forceDelete=True)
    _poll(
        lambda: _app_state(rh, app_arn),
        lambda s: s == "gone",
        "the app deletion",
        _budget_s(ctx, 240.0, 60),
        240.0,
    )

    unknown_app = ("ResourceNotFoundException", f"App not found for appArn {app_arn}")
    got = _refusal(lambda: rh.start_resource_grouping_recommendation_task(appArn=app_arn))
    assert got == unknown_app, f"starting a grouping task on the deleted app gave {got!r}"

    got = _refusal(lambda: rh.describe_resource_grouping_recommendation_task(appArn=app_arn))
    assert got == unknown_app, f"describing the deleted app's latest grouping task gave {got!r}"

    got = _refusal(lambda: rh.list_resource_grouping_recommendations(appArn=app_arn))
    assert got == unknown_app, f"listing the deleted app's grouping recommendations gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

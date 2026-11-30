"""describe-metric-filters-on-deleted-log-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-metric-filters-on-deleted-log-group-rejected'
GROUP = 'metric-filters'
SERVICES = ['logs']


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _filter_names(logs, group: str) -> list:
    """Every metric filter name DescribeMetricFilters lists for ``group``."""
    names, kwargs = [], {"logGroupName": group}
    while True:
        page = logs.describe_metric_filters(**kwargs)
        names.extend(f["filterName"] for f in page["metricFilters"])
        token = page.get("nextToken")
        if not token:
            return sorted(names)
        kwargs["nextToken"] = token


def _await_names(logs, group: str, want: list) -> list:
    """Poll until ``group`` lists exactly the filters ``want``."""
    deadline = time.monotonic() + 60
    seen = None
    while time.monotonic() < deadline:
        seen = _filter_names(logs, group)
        if seen == want:
            return seen
        time.sleep(2)
    raise AssertionError(f"metric filters of the group never became {want!r}; last read {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deleted metric filter drops out of its live group's listing and its delete cannot repeat,
    while listing the filters of a deleted log group is refused as not found.
    """
    logs = ctx.client("logs")
    kept = ctx.unique_name("sim2real-mf-kept-")
    doomed = ctx.unique_name("sim2real-mf-gone-")
    namespace = ctx.unique_name("Sim2RealMf")
    for group in (kept, doomed):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
        for suffix in ("errors", "warnings"):
            name = f"{group}-{suffix}"
            logs.put_metric_filter(
                logGroupName=group,
                filterName=name,
                filterPattern=suffix.upper().rstrip("S"),
                metricTransformations=[{
                    "metricName": suffix, "metricNamespace": namespace, "metricValue": "1",
                }],
            )
            ctx.on_cleanup(_teardown(
                lambda g=group, n=name: logs.delete_metric_filter(logGroupName=g, filterName=n),
                "ResourceNotFoundException"))

    for group in (kept, doomed):
        _await_names(logs, group, [f"{group}-errors", f"{group}-warnings"])

    logs.delete_metric_filter(logGroupName=kept, filterName=f"{kept}-errors")
    _await_names(logs, kept, [f"{kept}-warnings"])
    code, message = _refusal(
        lambda: logs.delete_metric_filter(logGroupName=kept, filterName=f"{kept}-errors")
    )
    assert (code, message) == ("ResourceNotFoundException", "The specified metric filter does not exist."), (
        f"deleting the same metric filter twice returned {(code, message)!r}"
    )

    logs.delete_log_group(logGroupName=doomed)
    code, message = _refusal(lambda: logs.describe_metric_filters(logGroupName=doomed))
    assert (code, message) == ("ResourceNotFoundException", "The specified log group does not exist."), (
        f"listing the metric filters of a deleted log group returned {(code, message)!r}"
    )

    assert _filter_names(logs, kept) == [f"{kept}-warnings"], (
        "control: the live group must still list its remaining filter"
    )

    # The same name created again is a new log group, with none of the old group's filters.
    logs.create_log_group(logGroupName=doomed, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=doomed),
                             "ResourceNotFoundException"))
    reborn = _filter_names(logs, doomed)
    assert reborn == [], f"a log group recreated under the same name listed filters {reborn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

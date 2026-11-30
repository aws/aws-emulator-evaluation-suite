"""delete-metric-filter-name-with-colon-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-metric-filter-name-with-colon-rejected"
GROUP = "metric-filters"
SERVICES = ["logs"]


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _undo(call, missing: str):
    def run_undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _filter_names(logs, group: str) -> set[str]:
    names: set[str] = set()
    for page in logs.get_paginator("describe_metric_filters").paginate(logGroupName=group):
        names.update(f["filterName"] for f in page["metricFilters"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteMetricFilter refuses a filter name containing ':' with InvalidParameterException and
    leaves the filter in place; the same delete with the legal name removes it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mfdel-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _undo(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    name = ctx.unique_name("errors-")
    logs.put_metric_filter(
        logGroupName=group,
        filterName=name,
        filterPattern="ERROR",
        metricTransformations=[{
            "metricName": "ErrorLines",
            "metricNamespace": ctx.unique_name("sim2real-ns-"),
            "metricValue": "1",
        }],
    )
    ctx.on_cleanup(_undo(
        lambda: logs.delete_metric_filter(logGroupName=group, filterName=name),
        "ResourceNotFoundException",
    ))
    assert _filter_names(logs, group) == {name}, "the new metric filter is not listed"

    code, message = _refused(
        lambda: logs.delete_metric_filter(logGroupName=group, filterName=f"{name}:x")
    )
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'filterName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [^:*]*",
    ), f"a filter name with ':' was answered {code!r} {message!r}"
    remaining = _filter_names(logs, group)
    assert remaining == {name}, f"after the refused delete the group lists {sorted(remaining)!r}"

    logs.delete_metric_filter(logGroupName=group, filterName=name)
    remaining = _filter_names(logs, group)
    assert remaining == set(), f"after the legal delete the group still lists {sorted(remaining)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

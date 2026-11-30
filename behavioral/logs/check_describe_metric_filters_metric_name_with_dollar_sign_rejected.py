"""describe-metric-filters-metric-name-with-dollar-sign-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-metric-filters-metric-name-with-dollar-sign-rejected"
GROUP = "input-bounds"
SERVICES = ["logs"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _filters_for(logs, name: str, namespace: str) -> list[str]:
    pages = logs.get_paginator("describe_metric_filters").paginate(
        metricName=name, metricNamespace=namespace
    )
    return [f["filterName"] for page in pages for f in page["metricFilters"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeMetricFilters finds a filter by its metric name and namespace, and refuses a
    metricName holding '$', which the metric name grammar excludes, with InvalidParameterException.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dmfd-")
    namespace = ctx.unique_name("Sim2RealDollar")
    filter_name = "orders-counted"
    metric = "OrdersPlaced"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    logs.put_metric_filter(
        logGroupName=group,
        filterName=filter_name,
        filterPattern="ORDER",
        metricTransformations=[
            {"metricName": metric, "metricNamespace": namespace, "metricValue": "1"}
        ],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: logs.delete_metric_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException",
    ))

    # The legal neighbour: the same name without the '$' finds the filter.
    found = _filters_for(logs, metric, namespace)
    assert found == [filter_name], (
        f"metricName {metric!r} in its own namespace matched filters {found!r}, "
        f"expected [{filter_name!r}]"
    )

    got = _refusal(lambda: logs.describe_metric_filters(
        metricName=metric + "$", metricNamespace=namespace
    ))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'metricName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [^:*$]*",
    )
    assert got == want, f"metricName {metric + '$'!r} answered {got!r}, expected {want!r}"

    # The refused read changed nothing: the filter is still found by its legal name.
    again = _filters_for(logs, metric, namespace)
    assert again == [filter_name], f"after the refusal the filter lookup returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

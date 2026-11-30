"""describe-metric-filters-namespace-over-255-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-metric-filters-namespace-over-255-chars-rejected"
GROUP = "validation"
SERVICES = ["logs"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _drop_filter(logs, group: str, name: str):
    def undo() -> None:
        try:
            logs.delete_metric_filter(logGroupName=group, filterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeMetricFilters matches a filter by a 255-character metric namespace and refuses a
    256-character one; the filter itself stays readable by that namespace afterwards.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mfns-")
    filter_name = ctx.unique_name("sim2real-mfns-f-")
    metric = ctx.unique_name("Mfns")
    stem = ctx.unique_name("sim2real/ns-")
    namespace = stem + "n" * (255 - len(stem))
    assert len(namespace) == 255, f"namespace is {len(namespace)} characters, wanted 255"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.put_metric_filter(
        logGroupName=group,
        filterName=filter_name,
        filterPattern="ERROR",
        metricTransformations=[
            {"metricName": metric, "metricNamespace": namespace, "metricValue": "1"}
        ],
    )
    ctx.on_cleanup(_drop_filter(logs, group, filter_name))

    def by_namespace() -> list:
        found = logs.describe_metric_filters(metricName=metric, metricNamespace=namespace)
        return [(f["logGroupName"], f["filterName"]) for f in found["metricFilters"]]

    matched = by_namespace()
    assert matched == [(group, filter_name)], (
        f"a 255-character namespace matched {matched!r}, expected only the created filter"
    )

    longer = namespace + "n"
    got = _refusal(lambda: logs.describe_metric_filters(metricName=metric, metricNamespace=longer))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'metricNamespace' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    ), f"a 256-character namespace gave {got!r}"

    again = by_namespace()
    assert again == [(group, filter_name)], f"after the refusal the namespace matches {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

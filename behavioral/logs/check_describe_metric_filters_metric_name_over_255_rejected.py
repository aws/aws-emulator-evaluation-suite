"""describe-metric-filters-metric-name-over-255-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-metric-filters-metric-name-over-255-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_LONGEST = 255


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _filters_for(logs, name: str, namespace: str) -> list:
    """Filter names DescribeMetricFilters returns for one metric, across every page."""
    pages = logs.get_paginator("describe_metric_filters").paginate(
        metricName=name, metricNamespace=namespace
    )
    return sorted(f["filterName"] for page in pages for f in page["metricFilters"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeMetricFilters selects filters by a metricName of up to 255 characters, returning only
    the filter publishing that metric, and refuses a 256-character metricName with a length message.
    """
    logs = ctx.client("logs")
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    group = ctx.unique_name("sim2real-dmf-")
    namespace = ctx.unique_name("sim2real/dmf-")
    longest = (group + "-metric-").ljust(_LONGEST, "q")
    sibling = longest[:-1] + "r"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _quietly_gone(lambda: logs.delete_log_group(logGroupName=group)))

    chosen, other = f"{group}-chosen", f"{group}-other"
    for filter_name, metric in ((chosen, longest), (other, sibling)):
        logs.put_metric_filter(
            logGroupName=group,
            filterName=filter_name,
            filterPattern="",
            metricTransformations=[
                {"metricName": metric, "metricNamespace": namespace, "metricValue": "1"}
            ],
        )
        ctx.on_cleanup(lambda f=filter_name: _quietly_gone(
            lambda: logs.delete_metric_filter(logGroupName=group, filterName=f)
        ))

    found: list = []
    for attempt in range(8):
        found = _filters_for(logs, longest, namespace)
        if found == [chosen]:
            break
        time.sleep(min(2 ** attempt, 15))
    assert found == [chosen], (
        f"a {_LONGEST}-character metricName selected {found!r}, expected only {chosen!r}"
    )
    assert _filters_for(logs, sibling, namespace) == [other], "the sibling metric did not select its filter"

    too_long = longest + "q"
    refused = _refusal(
        lambda: raw.describe_metric_filters(metricName=too_long, metricNamespace=namespace)
    )
    assert refused == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'metricName' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LONGEST}",
    ), f"a {len(too_long)}-character metricName answered {refused!r}"

    described = logs.describe_metric_filters(logGroupName=group)["metricFilters"]
    assert sorted(f["filterName"] for f in described) == sorted([chosen, other]), (
        f"the group's filters after the refusal were {described!r}"
    )


def _quietly_gone(delete) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""put-metric-filter-two-ellipses-rejected-and-not-stored."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-filter-two-ellipses-rejected-and-not-stored"
GROUP = "filter-patterns"
SERVICES = ["logs"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the metric filter was expected to be refused, but it was stored: {result!r}")


def _stored(logs, group):
    """``{filterName: (filterPattern, metricTransformations)}`` for every metric filter on ``group``."""
    pages = logs.get_paginator("describe_metric_filters").paginate(logGroupName=group)
    return {
        f["filterName"]: (f["filterPattern"], f["metricTransformations"])
        for page in pages
        for f in page["metricFilters"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """PutMetricFilter refuses a space-delimited pattern holding two ellipses and stores nothing,
    while the same filter with one ellipsis is stored with its pattern and transformation as sent.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mf-ellipsis-")
    namespace = ctx.unique_name("sim2real-ns-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))

    def transform(name):
        return [{"metricName": name, "metricNamespace": namespace, "metricValue": "$bytes"}]

    doubled = "[..., status=503, ..., bytes]"
    ctx.on_cleanup(_teardown(
        lambda g=group: logs.delete_metric_filter(logGroupName=g, filterName="doubled"),
        "ResourceNotFoundException"))
    got = _refusal(lambda: logs.put_metric_filter(
        logGroupName=group, filterName="doubled", filterPattern=doubled,
        metricTransformations=transform("Doubled")))
    assert got == ("InvalidParameterException", "Duplicate field '...'"), (
        f"a metric filter pattern with two ellipses must be refused as a duplicate field; got {got!r}"
    )

    single = "[..., status=503, bytes]"
    logs.put_metric_filter(logGroupName=group, filterName="single", filterPattern=single,
                           metricTransformations=transform("Single"))
    ctx.on_cleanup(_teardown(
        lambda g=group: logs.delete_metric_filter(logGroupName=g, filterName="single"),
        "ResourceNotFoundException"))

    want = {"single": (single, transform("Single"))}
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        stored = _stored(logs, group)
        if stored == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert stored == want, (
        f"only the single-ellipsis filter may be stored, with its pattern and transformation as sent; "
        f"got {stored!r}"
    )

    tested = logs.test_metric_filter(
        filterPattern=stored["single"][0],
        logEventMessages=["203.0.113.9 GET /orders 503 41", "203.0.113.9 GET /orders 200 17"],
    )["matches"]
    values = [(m["eventMessage"], m["extractedValues"].get("$bytes")) for m in tested]
    assert values == [("203.0.113.9 GET /orders 503 41", "41")], (
        f"the stored pattern must match only the 503 line and extract its size; got {values!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

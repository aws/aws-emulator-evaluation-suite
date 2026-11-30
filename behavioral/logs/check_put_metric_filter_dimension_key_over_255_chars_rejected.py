"""put-metric-filter-dimension-key-over-255-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-filter-dimension-key-over-255-chars-rejected"
GROUP = "input-bounds"
SERVICES = ["logs"]

_KEY_MAX = 255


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


def _filters(logs, group: str) -> dict[str, dict]:
    pages = logs.get_paginator("describe_metric_filters").paginate(logGroupName=group)
    return {f["filterName"]: f for page in pages for f in page["metricFilters"]}


def _transform(namespace: str, key: str) -> list[dict]:
    return [{"metricName": "ItemsOrdered", "metricNamespace": namespace,
             "metricValue": "$.items", "dimensions": {key: "$.region"}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricFilter stores a filter whose dimension key is 255 characters, key intact, and
    refuses a 256-character key with InvalidParameterException without creating that filter.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mfdk-")
    namespace = ctx.unique_name("Sim2RealDimKey")
    key = "k" * _KEY_MAX

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))

    logs.put_metric_filter(
        logGroupName=group, filterName="at-bound", filterPattern="{ $.items > 0 }",
        metricTransformations=_transform(namespace, key),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: logs.delete_metric_filter(logGroupName=group, filterName="at-bound"),
        "ResourceNotFoundException",
    ))

    got = _refusal(lambda: logs.put_metric_filter(
        logGroupName=group, filterName="past-bound", filterPattern="{ $.items > 0 }",
        metricTransformations=_transform(namespace, key + "k"),
    ))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'metricTransformations.1.member.dimensions' "
        "failed to satisfy constraint: Map keys must satisfy constraint: "
        "[Member must have length less than or equal to 255, "
        "Member must have length greater than or equal to 0]",
    )
    assert got == want, f"a 256-character dimension key answered {got!r}, expected {want!r}"

    filters = _filters(logs, group)
    assert sorted(filters) == ["at-bound"], f"the group holds filters {sorted(filters)!r}"
    stored = filters["at-bound"]["metricTransformations"][0].get("dimensions")
    assert stored == {key: "$.region"}, (
        f"the accepted filter stored dimension keys of length "
        f"{sorted(len(k) for k in (stored or {}))!r}, expected one key of 255"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

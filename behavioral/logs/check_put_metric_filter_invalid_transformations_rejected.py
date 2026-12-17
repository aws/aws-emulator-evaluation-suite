"""put-metric-filter-invalid-transformations-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-filter-invalid-transformations-rejected"
GROUP = "metric-filters"
SERVICES = ["logs"]

_REFUSED = "InvalidParameterException"


def _gone_ok(undo):
    """Run ``undo``; only the log group's own not-found code counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` the call fails with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet AWS accepted it: {answer!r}")


def _filters_named(logs, group: str) -> dict:
    """Every metric filter on ``group``, keyed by its name."""
    found = {}
    for page in logs.get_paginator("describe_metric_filters").paginate(logGroupName=group):
        for item in page["metricFilters"]:
            found[item["filterName"]] = item
    return found


def _transform(namespace: str, value: str) -> list:
    return [{"metricName": "Latency", "metricNamespace": namespace, "metricValue": value}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricFilter refuses a reserved AWS/ namespace, malformed field selection criteria, a
    field reference as the value of a term pattern, a non-number value and an unknown system field,
    while the same filter with a static value and the @source.log system field is stored.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mf-refusals-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))

    accepted = ctx.unique_name("sim2real-mf-ok-")
    logs.put_metric_filter(
        logGroupName=group,
        filterName=accepted,
        filterPattern="ERROR",
        metricTransformations=_transform("OrderService", "1"),
        emitSystemFieldDimensions=["@source.log"],
    )
    stored = _filters_named(logs, group)
    assert accepted in stored, f"the accepted filter is not listed; filters are {sorted(stored)!r}"
    assert stored[accepted].get("emitSystemFieldDimensions") == ["@source.log"], (
        f"stored filter read back emitSystemFieldDimensions "
        f"{stored[accepted].get('emitSystemFieldDimensions')!r}"
    )
    assert stored[accepted]["metricTransformations"][0]["metricValue"] == "1", (
        f"stored filter read back {stored[accepted]['metricTransformations']!r}"
    )

    cases = [
        (
            "reserved-namespace",
            {"filterPattern": "ERROR", "metricTransformations": _transform("AWS/Custom", "1")},
            "Metric namespaces starting with AWS/ are reserved for AWS.",
        ),
        (
            "bogus-criteria",
            {
                "filterPattern": "ERROR",
                "metricTransformations": _transform("OrderService", "1"),
                "fieldSelectionCriteria": "bogus criteria",
            },
            "The provided field selection criteria is invalid",
        ),
        (
            "term-with-field-value",
            {"filterPattern": "ERROR", "metricTransformations": _transform("OrderService", "$.latency")},
            "The specified filter pattern requires metric values to be static numbers",
        ),
        (
            "json-unknown-selector",
            {"filterPattern": '{ $.a = "x" }', "metricTransformations": _transform("OrderService", "$a")},
            "Invalid metric transformation: metric value $a must be a valid number",
        ),
        (
            "space-delimited-json-value",
            {"filterPattern": "[ip, size]", "metricTransformations": _transform("OrderService", "$.size")},
            "Invalid metric transformation: metric value $.size must be a valid number",
        ),
        (
            "unknown-system-field",
            {
                "filterPattern": "ERROR",
                "metricTransformations": _transform("OrderService", "1"),
                "emitSystemFieldDimensions": ["bogus"],
            },
            "The provided system fields are invalid. The supported system fields are - "
            "[@aws.region, @aws.account, @source.log]",
        ),
    ]
    refused_names = []
    for label, params, message in cases:
        name = ctx.unique_name(f"sim2real-mf-{label}-")
        refused_names.append(name)
        got = _refused(lambda n=name, p=params: logs.put_metric_filter(logGroupName=group, filterName=n, **p))
        assert got == (_REFUSED, message), f"{label}: PutMetricFilter answered {got!r}"

    after = _filters_named(logs, group)
    leaked = [n for n in refused_names if n in after]
    assert leaked == [], f"{len(leaked)} refused filter(s) were stored anyway"
    assert set(after) == {accepted}, f"the group holds filters {sorted(after)!r}, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""metric-filter-transformed-and-system-field-members-round-trip."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'metric-filter-transformed-and-system-field-members-round-trip'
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


def _described(logs, group: str, name: str) -> dict | None:
    """The metric filter ``name`` of ``group`` as DescribeMetricFilters reports it."""
    kwargs = {"logGroupName": group, "filterNamePrefix": name}
    while True:
        page = logs.describe_metric_filters(**kwargs)
        for item in page["metricFilters"]:
            if item["filterName"] == name:
                return item
        token = page.get("nextToken")
        if not token:
            return None
        kwargs["nextToken"] = token


def _await_filter(logs, group: str, name: str, pattern: str) -> dict:
    """Poll until the filter is described with ``pattern``."""
    deadline = time.monotonic() + 60
    seen = None
    while time.monotonic() < deadline:
        seen = _described(logs, group, name)
        if seen is not None and seen.get("filterPattern") == pattern:
            return seen
        time.sleep(2)
    raise AssertionError(f"metric filter never described with pattern {pattern!r}; last {seen!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A metric filter on a transformed log group returns applyOnTransformedLogs, its system-field
    dimensions and selection criteria as given, and a second put replaces them.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mfx-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.put_transformer(
        logGroupIdentifier=group,
        transformerConfig=[
            {"parseJSON": {}},
            {"addKeys": {"entries": [{"key": "tier", "value": "gold"}]}},
        ],
    )
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))

    name = f"{group}-gold"
    namespace = ctx.unique_name("Sim2RealMfx")
    pattern = '{ $.tier = "gold" }'
    criteria = f'@aws.region = "{ctx.region}"'
    transformations = [{
        "metricName": "goldEvents",
        "metricNamespace": namespace,
        "metricValue": "1",
        "defaultValue": 0.0,
        "unit": "Count",
    }]
    logs.put_metric_filter(
        logGroupName=group,
        filterName=name,
        filterPattern=pattern,
        metricTransformations=transformations,
        applyOnTransformedLogs=True,
        emitSystemFieldDimensions=["@aws.account", "@aws.region"],
        fieldSelectionCriteria=criteria,
    )
    ctx.on_cleanup(_teardown(lambda: logs.delete_metric_filter(logGroupName=group, filterName=name),
                             "ResourceNotFoundException"))

    first = _await_filter(logs, group, name, pattern)
    assert first.get("logGroupName") == group, (
        f"logGroupName read back as {first.get('logGroupName')!r}, expected the filter's own group"
    )
    assert first.get("applyOnTransformedLogs") is True, (
        f"applyOnTransformedLogs read back as {first.get('applyOnTransformedLogs')!r}, expected True"
    )
    assert sorted(first.get("emitSystemFieldDimensions", [])) == ["@aws.account", "@aws.region"], (
        f"emitSystemFieldDimensions read back as {first.get('emitSystemFieldDimensions')!r}"
    )
    assert first.get("fieldSelectionCriteria") == criteria, (
        f"fieldSelectionCriteria read back as {first.get('fieldSelectionCriteria')!r}, expected {criteria!r}"
    )
    assert first.get("metricTransformations") == transformations, (
        f"metricTransformations read back as {first.get('metricTransformations')!r}, "
        f"expected {transformations!r}"
    )

    replaced_pattern = '{ $.tier = "silver" }'
    logs.put_metric_filter(
        logGroupName=group,
        filterName=name,
        filterPattern=replaced_pattern,
        metricTransformations=transformations,
    )
    second = _await_filter(logs, group, name, replaced_pattern)
    assert second.get("applyOnTransformedLogs") is False, (
        f"a put omitting applyOnTransformedLogs left it {second.get('applyOnTransformedLogs')!r}, "
        "expected the default False"
    )
    assert not second.get("emitSystemFieldDimensions"), (
        f"a put omitting emitSystemFieldDimensions left {second.get('emitSystemFieldDimensions')!r}"
    )
    assert not second.get("fieldSelectionCriteria"), (
        f"a put omitting fieldSelectionCriteria left {second.get('fieldSelectionCriteria')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""put-metric-filter-field-selection-criteria-over-limit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-filter-field-selection-criteria-over-limit-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_MAX_CRITERIA = 2000


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


# The region names below are values the selection compares against, not where any call is sent;
# their lengths make the joined criteria land exactly on the bound.
def _criteria(last: str) -> str:
    """Fifty-eight `@aws.region` equalities and ``last``, joined by OR."""
    return " OR ".join(['@aws.region = "ap-southeast-1"'] * 58 + [last])


def _filters(logs, group: str) -> dict[str, dict]:
    pages = logs.get_paginator("describe_metric_filters").paginate(logGroupName=group)
    return {f["filterName"]: f for page in pages for f in page["metricFilters"]}


def _filter_seen(logs, group: str, name: str) -> dict:
    """Poll DescribeMetricFilters until ``name`` is listed; raise after 60 s."""
    deadline = time.monotonic() + 60
    while True:
        found = _filters(logs, group)
        if name in found:
            return found[name]
        if time.monotonic() > deadline:
            raise AssertionError(f"metric filter not listed after 60 s; listed {sorted(found)!r}")
        time.sleep(3)


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMetricFilter refuses a fieldSelectionCriteria of 2001 characters and stores no filter,
    while the same selection at exactly 2000 characters is stored and read back unchanged, and an
    empty one is accepted and stored as no selection.
    """
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-pmfs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda name=group: _drop_group(logs, name))

    name = "selected-region-count"
    transform = [{"metricName": "SelectedEvents", "metricNamespace": group, "metricValue": "1"}]

    over = _criteria('@aws.account = "111122223333"')
    assert len(over) == _MAX_CRITERIA + 1, f"over-limit criteria has length {len(over)}"
    got = _refusal(
        lambda: logs.put_metric_filter(
            logGroupName=group,
            filterName=name,
            filterPattern="",
            metricTransformations=transform,
            fieldSelectionCriteria=over,
        )
    )
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'fieldSelectionCriteria' failed to satisfy "
        "constraint: Member must have length less than or equal to 2000",
    )
    assert got == want, f"2001-character criteria gave {got!r}, expected {want!r}"
    stored = _filters(logs, group)
    assert stored == {}, f"the refused put left filter(s) {sorted(stored)!r} on the group"

    at_limit = _criteria('@aws.region = "eu-central-1"')
    assert len(at_limit) == _MAX_CRITERIA, f"at-limit criteria has length {len(at_limit)}"
    logs.put_metric_filter(
        logGroupName=group,
        filterName=name,
        filterPattern="",
        metricTransformations=transform,
        fieldSelectionCriteria=at_limit,
    )
    seen = _filter_seen(logs, group, name)
    echoed = seen.get("fieldSelectionCriteria", "")
    assert echoed == at_limit, (
        f"stored criteria has length {len(echoed)} and differs from the 2000-character one sent"
    )
    assert seen["metricTransformations"][0]["metricName"] == "SelectedEvents", (
        f"stored transformation is {seen['metricTransformations']!r}"
    )

    unselected = "every-event-count"
    logs.put_metric_filter(
        logGroupName=group,
        filterName=unselected,
        filterPattern="",
        metricTransformations=transform,
        fieldSelectionCriteria="",
    )
    plain = _filter_seen(logs, group, unselected)
    assert "fieldSelectionCriteria" not in plain, (
        f"an empty criteria was stored as {plain.get('fieldSelectionCriteria')!r}, expected none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

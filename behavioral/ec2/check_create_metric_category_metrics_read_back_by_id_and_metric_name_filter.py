"""create-metric-category-metrics-read-back-by-id-and-metric-name-filter."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-metric-category-metrics-read-back-by-id-and-metric-name-filter"
GROUP = "relation"
SERVICES = ["ec2"]

# CloudWatch-format names, which every Region accepts; the OpenTelemetry names are Regional.
_METRICS = ["CPUUtilization10Sec", "GPUUtilization"]
_ABSENT_METRIC = "GPUMemoryUtilization"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result.get('MetricCategories')!r}")


def _ids_with_metric(ec2, metric: str) -> set[str]:
    """Ids of every metric category the metric-name filter returns for ``metric``, over all pages."""
    ids: set[str] = set()
    pages = ec2.get_paginator("describe_metric_categories").paginate(
        Filters=[{"Name": "metric-name", "Values": [metric]}]
    )
    for page in pages:
        ids.update(c["MetricCategoryId"] for c in page["MetricCategories"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeMetricCategories returns each metric CreateMetricCategory set, by id and through the
    metric-name filter, which leaves it out for a metric it lacks; its create-time tags reach
    DescribeTags, and once deleted, a read by its id is refused as not found.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-detailed-monitoring.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-mc-")
    created = ec2.create_metric_category(
        Metrics=list(_METRICS),
        ClientToken=label,
        TagSpecifications=[{
            "ResourceType": "metric-category",
            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["MetricCategory"]
    category_id = created["MetricCategoryId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_metric_category(MetricCategoryId=category_id),
        "InvalidMetricCategoryId.NotFound",
    ))
    assert re.fullmatch(r"mc-[0-9a-f]{8,17}", category_id), f"metric category id has an unexpected shape: {category_id!r}"
    assert sorted(created["Metrics"]) == sorted(_METRICS), f"the create answer holds metrics {created['Metrics']!r}"

    deadline = time.monotonic() + 60.0
    while True:
        found = ec2.describe_metric_categories(MetricCategoryIds=[category_id])["MetricCategories"]
        if found:
            break
        assert time.monotonic() < deadline, "DescribeMetricCategories never returned the created category by id"
        time.sleep(2)
    assert len(found) == 1, f"a read by one id returned {len(found)} categories"
    read = found[0]
    assert read["MetricCategoryId"] == category_id, "a read by id returned another category"
    assert sorted(read["Metrics"]) == sorted(_METRICS), f"the read holds metrics {read['Metrics']!r}, set {_METRICS!r}"

    deadline = time.monotonic() + 60.0
    while True:
        tagged = ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [category_id]}])["Tags"]
        pairs = {(t["Key"], t["Value"]) for t in tagged}
        if {("Name", label), ("sim2real", CHECK)} <= pairs:
            break
        assert time.monotonic() < deadline, f"DescribeTags never showed both tags set at create: {sorted(pairs)!r}"
        time.sleep(2)
    assert {t["ResourceType"] for t in tagged} == {"metric-category"}, (
        f"the category's tags report resource types {sorted({t['ResourceType'] for t in tagged})!r}"
    )

    for metric in _METRICS:
        assert category_id in _ids_with_metric(ec2, metric), (
            f"the metric-name filter for {metric!r} does not return the category that holds it"
        )
    assert category_id not in _ids_with_metric(ec2, _ABSENT_METRIC), (
        f"the metric-name filter for {_ABSENT_METRIC!r} returned a category that does not hold it"
    )

    ec2.delete_metric_category(MetricCategoryId=category_id)
    code, message = _refusal(lambda: ec2.describe_metric_categories(MetricCategoryIds=[category_id]))
    assert code == "InvalidMetricCategoryId.NotFound", f"a read by id after the delete gave code {code!r}"
    expected = f"The metric category id(s) {category_id} do not exist."
    assert message == expected, f"a read by id after the delete gave message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

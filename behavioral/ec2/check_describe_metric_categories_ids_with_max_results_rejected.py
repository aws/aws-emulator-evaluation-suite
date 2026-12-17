"""describe-metric-categories-ids-with-max-results-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-metric-categories-ids-with-max-results-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_METRICS = ["CPUUtilization10Sec"]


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
    raise AssertionError(
        f"expected a refusal, but the call succeeded with {len(result.get('MetricCategories', []))} categories"
    )


def _by_id(ec2, category_id: str) -> list[dict]:
    """The category read by its id, polled until it is visible."""
    deadline = time.monotonic() + 60.0
    while True:
        found = ec2.describe_metric_categories(MetricCategoryIds=[category_id])["MetricCategories"]
        if found:
            return found
        assert time.monotonic() < deadline, "DescribeMetricCategories never returned the created category by id"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeMetricCategories refuses MetricCategoryIds combined with MaxResults with
    InvalidParameterCombination, while each of the two alone reads the same category.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeMetricCategories.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-mc-combo-")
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

    found = _by_id(ec2, category_id)
    assert [c["MetricCategoryId"] for c in found] == [category_id], f"a read by id returned {len(found)} categories"
    assert found[0]["Metrics"] == _METRICS, f"a read by id holds metrics {found[0]['Metrics']!r}"

    paged = ec2.get_paginator("describe_metric_categories").paginate(PaginationConfig={"PageSize": 5})
    sizes: list[int] = []
    listed: set[str] = set()
    for page in paged:
        sizes.append(len(page["MetricCategories"]))
        listed.update(c["MetricCategoryId"] for c in page["MetricCategories"])
    assert max(sizes) <= 5, f"a MaxResults=5 page held {max(sizes)} categories"
    assert category_id in listed, "paging with MaxResults alone never returned the created category"

    got = _refusal(lambda: ec2.describe_metric_categories(MetricCategoryIds=[category_id], MaxResults=5))
    assert got == (
        "InvalidParameterCombination", "The parameter MetricCategoryIds cannot be used with the parameter MaxResults"
    ), f"MetricCategoryIds with MaxResults gave {got!r}"

    after = _by_id(ec2, category_id)
    assert after[0]["Metrics"] == _METRICS, f"after the refused read the category holds {after[0]['Metrics']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

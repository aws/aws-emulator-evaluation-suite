"""tag-query-group-drops-resource-after-untag."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-query-group-drops-resource-after-untag"
GROUP = "data-plane"
SERVICES = ["resource-groups"]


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


def _members(rg, group: str) -> set[str]:
    """Every resource ARN ListGroupResources resolves for ``group``, across all pages."""
    arns: set[str] = set()
    kwargs = {"Group": group, "MaxResults": 50}
    for _ in range(20):
        page = rg.list_group_resources(**kwargs)
        assert page.get("QueryErrors", []) == [], f"group query reported errors: {page['QueryErrors']!r}"
        arns.update(r["Identifier"]["ResourceArn"] for r in page["Resources"])
        token = page.get("NextToken")
        if not token:
            return arns
        kwargs["NextToken"] = token
    raise AssertionError("ListGroupResources still paging after 20 pages")


def _until(ctx, probe, settled, budget_s: float = 240.0):
    """Re-read ``probe()`` until ``settled(result)`` holds or the budget runs out; return the last read."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + cap
    last = probe()
    while not settled(last) and time.monotonic() < deadline:
        time.sleep(2.0)
        last = probe()
    return last


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A tag-query group's membership follows the resources' tags: a queue whose matching tag is
    removed leaves the group while a queue still carrying the tag stays in it.
    """
    sqs = ctx.client("sqs")
    rg = ctx.client("resource-groups")
    marker = ctx.unique_name("sim2real-rguntag-")

    arns = {}
    urls = {}
    for label in ("kept", "untagged"):
        url = sqs.create_queue(
            QueueName=f"{marker}-{label}", tags={"sim2real": CHECK, "member-of": marker}
        )["QueueUrl"]
        ctx.on_cleanup(
            _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
        )
        urls[label] = url
        arns[label] = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ]

    group = ctx.unique_name("sim2real-rguntag-grp-")
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps(
            {"ResourceTypeFilters": ["AWS::SQS::Queue"], "TagFilters": [{"Key": "member-of", "Values": [marker]}]}
        ),
    }
    rg.create_group(Name=group, ResourceQuery=query, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=group), "NotFoundException"))

    both = set(arns.values())
    before = _until(ctx, lambda: _members(rg, group), lambda got: both <= got)
    assert before == both, f"group should hold both tagged queues, got {sorted(before)!r}"

    sqs.untag_queue(QueueUrl=urls["untagged"], TagKeys=["member-of"])
    remaining = sqs.list_queue_tags(QueueUrl=urls["untagged"]).get("Tags", {})
    assert "member-of" not in remaining, f"queue still carries the removed tag: {remaining!r}"

    after = _until(ctx, lambda: _members(rg, group), lambda got: arns["untagged"] not in got)
    assert after == {arns["kept"]}, (
        f"after the tag was removed the group should hold only the still-tagged queue; got {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

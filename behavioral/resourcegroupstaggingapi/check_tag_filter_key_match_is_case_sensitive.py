"""tag-filter-key-match-is-case-sensitive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-filter-key-match-is-case-sensitive"
GROUP = "data-plane"
SERVICES = ["resourcegroupstaggingapi"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, probe, done, what: str, cap_s: float = 180.0):
    """Poll ``probe`` until ``done`` holds on its answer; raise quoting the last answer."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    deadline = time.monotonic() + cap
    last = probe()
    while not done(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {cap:.0f}s; last answer {last!r}")
        time.sleep(2.0)
        last = probe()
    return last


def _pages(call, field: str, **kwargs) -> list:
    out, token = [], ""
    while True:
        page = call(**kwargs, **({"PaginationToken": token} if token else {}))
        out.extend(page[field])
        token = page.get("PaginationToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Tag keys differing only in letter case are distinct: each TagFilter matches only its own
    spelling, and GetTagKeys and GetTagValues report the two keys apart.
    """
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")
    rgt = ctx.client("resourcegroupstaggingapi")

    q_name = ctx.unique_name("sim2real-rgt-case-")
    q_url = sqs.create_queue(QueueName=q_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=q_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert q_arn.startswith("arn:") and q_arn.endswith(f":{q_name}"), (
        f"GetQueueAttributes returned a QueueArn of unexpected shape: {q_arn!r}"
    )

    t_name = ctx.unique_name("sim2real-rgt-case-")
    t_arn = sns.create_topic(Name=t_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    # DeleteTopic succeeds on a topic that is already gone, so no not-found code applies.
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=t_arn)))
    assert t_arn.startswith("arn:") and t_arn.endswith(f":{t_name}"), (
        f"CreateTopic returned a TopicArn of unexpected shape: {t_arn!r}"
    )

    mixed = ctx.unique_name("sim2real-Rgt-Owner-")
    lower = mixed.lower()
    assert mixed != lower, f"the generated key {mixed!r} has no upper-case letter"

    for arn, key, value in ((q_arn, mixed, "upper"), (t_arn, lower, "lower")):
        out = rgt.tag_resources(ResourceARNList=[arn], Tags={key: value})
        assert out["FailedResourcesMap"] == {}, (
            f"tagging with {key!r} reported failures: {out['FailedResourcesMap']!r}"
        )

    def matched(key):
        return {
            m["ResourceARN"]
            for m in _pages(rgt.get_resources, "ResourceTagMappingList", TagFilters=[{"Key": key}])
        }

    by_mixed = _settle(ctx, lambda: matched(mixed), lambda s: q_arn in s, "the mixed-case key")
    assert by_mixed == {q_arn}, (
        f"a filter on {mixed!r} matched {sorted(by_mixed)!r}, expected only the queue"
    )
    by_lower = _settle(ctx, lambda: matched(lower), lambda s: t_arn in s, "the lower-case key")
    assert by_lower == {t_arn}, (
        f"a filter on {lower!r} matched {sorted(by_lower)!r}, expected only the topic"
    )

    keys = _settle(
        ctx,
        lambda: set(_pages(rgt.get_tag_keys, "TagKeys")),
        lambda s: {mixed, lower} <= s,
        "both spellings in GetTagKeys",
    )
    assert {mixed, lower} <= keys, f"GetTagKeys lacks one spelling of {mixed!r}"

    upper_values, lower_values = _settle(
        ctx,
        lambda: (
            _pages(rgt.get_tag_values, "TagValues", Key=mixed),
            _pages(rgt.get_tag_values, "TagValues", Key=lower),
        ),
        lambda pair: all(pair),
        "values for both spellings in GetTagValues",
    )
    assert (upper_values, lower_values) == (["upper"], ["lower"]), (
        f"GetTagValues gave {upper_values!r} for {mixed!r} and {lower_values!r} for {lower!r}; "
        f"each key should report only its own value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

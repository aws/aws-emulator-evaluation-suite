"""untag-resources-system-tag-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resources-system-tag-key-rejected"
GROUP = "rejection"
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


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


def _indexed(rgt, arn: str) -> dict:
    page = rgt.get_resources(ResourceARNList=[arn])["ResourceTagMappingList"]
    return {t["Key"]: t["Value"] for m in page for t in m["Tags"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UntagResources refuses the whole request when TagKeys holds an aws: key, so the customer key
    beside it stays on the queue; the same request without the aws: key removes it.
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    name = ctx.unique_name("sim2real-rgt-sys-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert arn.startswith("arn:") and arn.endswith(f":{name}"), (
        f"GetQueueAttributes returned a QueueArn of unexpected shape: {arn!r}"
    )

    key = ctx.unique_name("sim2real-rgt-own-")
    added = rgt.tag_resources(ResourceARNList=[arn], Tags={key: "keep"})
    assert added["FailedResourcesMap"] == {}, f"tagging failed: {added['FailedResourcesMap']!r}"
    _settle(
        ctx,
        lambda: sqs.list_queue_tags(QueueUrl=url).get("Tags", {}),
        lambda t: t.get(key) == "keep",
        "the customer tag in SQS's own tag list",
    )
    _settle(
        ctx,
        lambda: _indexed(rgt, arn),
        lambda t: t.get(key) == "keep",
        "the customer tag in a GetResources ARN-list query",
    )

    code, message = _refusal(
        lambda: rgt.untag_resources(ResourceARNList=[arn], TagKeys=[key, "aws:createdBy"])
    )
    assert code == "InvalidParameterException", (
        f"UntagResources with an aws: key gave {code!r} ({message!r}), expected "
        f"InvalidParameterException"
    )
    assert message == "The caller isn't allowed to modify system tags.", (
        f"the system-key refusal said {message!r}"
    )

    held = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert held == {"sim2real": CHECK, key: "keep"}, (
        f"after the refused untag SQS lists {held!r}; the customer key named beside the aws: key "
        f"must still be there"
    )

    indexed = _indexed(rgt, arn)
    assert indexed.get(key) == "keep", (
        f"after the refused untag GetResources shows the queue's tags as {indexed!r}"
    )

    removed = rgt.untag_resources(ResourceARNList=[arn], TagKeys=[key])
    assert removed["FailedResourcesMap"] == {}, (
        f"the untag without the aws: key reported failures: {removed['FailedResourcesMap']!r}"
    )
    after = _settle(
        ctx,
        lambda: sqs.list_queue_tags(QueueUrl=url).get("Tags", {}),
        lambda t: key not in t,
        "the accepted untag in SQS's own tag list",
    )
    assert after == {"sim2real": CHECK}, (
        f"after the accepted untag SQS lists {after!r}; only the create-time tag should remain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

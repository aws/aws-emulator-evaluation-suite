"""untagged-queue-searchable-then-leaves-tag-none-once-tagged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagged-queue-searchable-then-leaves-tag-none-once-tagged"
GROUP = "search"
SERVICES = ["resource-explorer-2"]


def _guarded(call, *absent_codes):
    """Run call() as a teardown; any error but the resource's own not-found code propagates."""

    def _go():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _go


def _until(fetch, ok, limit_s, gap_s=2.0):
    """Fetch repeatedly until ok(result); on timeout raise quoting the final result."""
    end = time.monotonic() + limit_s
    while True:
        result = fetch()
        if ok(result):
            return result
        if time.monotonic() >= end:
            raise AssertionError(f"condition unmet after {limit_s:.0f}s; final result {result!r}")
        time.sleep(gap_s)


def _state(rex):
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NONE"
        raise


def _region_index(ctx, rex):
    """Use an index already in the Region, or create one and delete it at the end."""
    if _state(rex) in ("NONE", "DELETED"):
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _off():
            _guarded(lambda: rex.delete_index(Arn=arn), "ResourceNotFoundException")()
            _until(lambda: _state(rex), lambda s: s in ("NONE", "DELETED"), 180.0)

        ctx.on_cleanup(_off)
    _until(lambda: _state(rex), lambda s: s == "ACTIVE", 180.0)


def _found(rex, view_arn, query):
    page = rex.search(ViewArn=view_arn, QueryString=query, MaxResults=100)
    return sorted(r["Arn"] for r in page["Resources"])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """A queue created with no tags is found by its id: filter and by tag:none (not by -tag:none);
    once tagged it is found by its tag, leaves tag:none and is matched by -tag:none.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    first_s = max(30.0, min(600.0, left - 150.0))
    wait_s = 180.0

    _region_index(ctx, rex)

    view_name = ctx.unique_name("sim2real-rexbare-")
    view_arn = rex.create_view(
        ViewName=view_name,
        IncludedProperties=[{"Name": "tags"}],
        Tags={"sim2real": CHECK},
    )["View"]["ViewArn"]
    ctx.on_cleanup(_guarded(lambda: rex.delete_view(ViewArn=view_arn), "ResourceNotFoundException"))
    view_shape = (
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/{re.escape(view_name)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert re.fullmatch(view_shape, view_arn), f"expected CreateView to return the view's own ARN, got {view_arn!r}"

    queue_name = ctx.unique_name("sim2real-rexbare-")
    qurl = sqs.create_queue(QueueName=queue_name)["QueueUrl"]
    ctx.on_cleanup(_guarded(lambda: sqs.delete_queue(QueueUrl=qurl), "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}", qarn), (
        f"expected GetQueueAttributes to return the queue's own ARN, got {qarn!r}"
    )
    by_id = f"id:{qarn}"

    listed = _until(lambda: _found(rex, view_arn, by_id), lambda got: got == [qarn], first_s)
    assert listed == [qarn], f"expected the untagged queue under its id: filter, got {listed!r}"
    untagged = _until(lambda: _found(rex, view_arn, f"{by_id} tag:none"), lambda got: got == [qarn], wait_s)
    assert untagged == [qarn], f"expected the untagged queue under id: plus tag:none, got {untagged!r}"
    inverted = _found(rex, view_arn, f"{by_id} -tag:none")
    assert inverted == [], f"expected -tag:none to exclude the untagged queue, got {inverted!r}"

    marker = ctx.unique_name("sim2real-rexbare-tag-")
    sqs.tag_queue(QueueUrl=qurl, Tags={"sim2real": marker})

    tagged = _until(lambda: _found(rex, view_arn, f"tag:sim2real={marker}"), lambda got: got == [qarn], wait_s)
    assert tagged == [qarn], f"expected the queue under its new tag, got {tagged!r}"
    still_bare = _until(lambda: _found(rex, view_arn, f"{by_id} tag:none"), lambda got: got == [], wait_s)
    assert still_bare == [], f"expected the tagged queue to leave tag:none, got {still_bare!r}"
    now_tagged = _until(lambda: _found(rex, view_arn, f"{by_id} -tag:none"), lambda got: got == [qarn], wait_s)
    assert now_tagged == [qarn], f"expected -tag:none to match the tagged queue, got {now_tagged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

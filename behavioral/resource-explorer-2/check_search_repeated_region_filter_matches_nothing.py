"""search-repeated-region-filter-matches-nothing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-repeated-region-filter-matches-nothing"
GROUP = "search"
SERVICES = ["resource-explorer-2"]


def _undo(fn, *gone_codes):
    """A cleanup calling fn(); only the resource's own not-found codes count as already gone."""

    def _run():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _wait_for(read, done, budget_s, pause_s=2.0):
    """Re-read until done(value) holds; raise with the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"not reached within {budget_s:.0f}s; last value {value!r}")
        time.sleep(pause_s)


def _index_state(rex):
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _own_index(ctx, rex):
    """Turn on the Region's index unless one is already there; remove only one made here."""
    if _index_state(rex) in ("ABSENT", "DELETED"):
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]

        def _drop():
            _undo(lambda: rex.delete_index(Arn=arn), "ResourceNotFoundException")()
            _wait_for(lambda: _index_state(rex), lambda s: s in ("ABSENT", "DELETED"), 180.0)

        ctx.on_cleanup(_drop)
    _wait_for(lambda: _index_state(rex), lambda s: s == "ACTIVE", 180.0)


def _arns(rex, view_arn, query):
    resp = rex.search(ViewArn=view_arn, QueryString=query, MaxResults=100)
    return sorted(r["Arn"] for r in resp["Resources"]), resp["Count"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """Separate filters AND together: two region: filters match nothing, since a resource sits in one
    Region, while one region: filter with comma-separated values ORs them and two tag: filters can both hold.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    sqs = ctx.client("sqs")
    budget = ctx.time_left()
    budget = 600.0 if budget is None else budget
    seen_budget = max(30.0, min(300.0, budget - 120.0))

    _own_index(ctx, rex)

    view_name = ctx.unique_name("sim2real-rexreg-")
    view_arn = rex.create_view(
        ViewName=view_name,
        IncludedProperties=[{"Name": "tags"}],
        Tags={"sim2real": CHECK},
    )["View"]["ViewArn"]
    ctx.on_cleanup(_undo(lambda: rex.delete_view(ViewArn=view_arn), "ResourceNotFoundException"))
    view_shape = (
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/{re.escape(view_name)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert re.fullmatch(view_shape, view_arn), f"expected CreateView to return the view's own ARN, got {view_arn!r}"

    first = ctx.unique_name("sim2real-rexreg-a-")
    second = ctx.unique_name("sim2real-rexreg-b-")
    queue_name = ctx.unique_name("sim2real-rexreg-")
    qurl = sqs.create_queue(
        QueueName=queue_name,
        tags={"sim2real": first, "sim2real-pair": second},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=qurl), "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}", qarn), (
        f"expected GetQueueAttributes to return the queue's own ARN, got {qarn!r}"
    )

    # A Region the queue is not in, used only as a filter value.
    elsewhere = "eu-west-1" if ctx.region != "eu-west-1" else "us-east-1"
    scoped = f"tag:sim2real={first}"

    one_region, _ = _wait_for(
        lambda: _arns(rex, view_arn, f"{scoped} region:{ctx.region}"),
        lambda got: got[0] == [qarn],
        seen_budget,
    )
    assert one_region == [qarn], f"expected the queue under its own region: filter, got {one_region!r}"

    two_regions, count = _arns(rex, view_arn, f"{scoped} region:{ctx.region} region:{elsewhere}")
    assert two_regions == [], f"expected no match for two region: filters, got {two_regions!r}"
    assert count["TotalResources"] == 0, f"expected Count.TotalResources=0 for two region: filters, got {count!r}"

    either_region, _ = _wait_for(
        lambda: _arns(rex, view_arn, f"{scoped} region:{elsewhere},{ctx.region}"),
        lambda got: got[0] == [qarn],
        seen_budget,
    )
    assert either_region == [qarn], f"expected comma-separated region values to OR, got {either_region!r}"

    both_tags, _ = _wait_for(
        lambda: _arns(rex, view_arn, f"{scoped} tag:sim2real-pair={second}"),
        lambda got: got[0] == [qarn],
        seen_budget,
    )
    assert both_tags == [qarn], f"expected two tag: filters the queue both carries to match it, got {both_tags!r}"

    wrong_pair, count = _arns(rex, view_arn, f"{scoped} tag:sim2real-pair={first}")
    assert wrong_pair == [], f"expected no match when the second tag: filter does not hold, got {wrong_pair!r}"
    assert count["TotalResources"] == 0, f"expected Count.TotalResources=0 for an unmet tag: filter, got {count!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

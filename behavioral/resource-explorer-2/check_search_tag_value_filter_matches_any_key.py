"""search-tag-value-filter-matches-any-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-tag-value-filter-matches-any-key"
GROUP = "search"
SERVICES = ["resource-explorer-2"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """A Search tag.value: filter returns every queue carrying that value under any key, and no
    queue whose only tag holds another value under the same key.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    sqs = ctx.client("sqs")
    _ensure_index(ctx, rex)
    view = _new_view(ctx, rex, [{"Name": "tags"}])

    left_key = _token(ctx, "rexleft")
    right_key = _token(ctx, "rexright")
    wanted = _token(ctx, "rexwant")
    unwanted = _token(ctx, "rexother")
    under_left = _new_queue(ctx, sqs, {left_key: wanted})
    under_right = _new_queue(ctx, sqs, {right_key: wanted})
    other_value = _new_queue(ctx, sqs, {left_key: unwanted})

    # The queue with the other value is the control that it is indexed with its tags at all.
    control = _wait_for(
        ctx, lambda: _settled(_hits(rex, view, f"tag.value:{unwanted}"), {other_value}),
        "the other-value queue to be searchable",
    )
    assert control == {other_value}, (
        f"tag.value:{unwanted} should return only the queue holding it; got {sorted(control)!r}"
    )

    by_value = _wait_for(
        ctx, lambda: _settled(_hits(rex, view, f"tag.value:{wanted}"), {under_left, under_right}),
        "both queues holding the wanted value to be searchable",
    )
    assert by_value == {under_left, under_right}, (
        f"tag.value:{wanted} should return the queues holding it under {left_key!r} and "
        f"{right_key!r}; got {len(by_value)} ARN(s): {sorted(by_value)!r}"
    )
    assert other_value not in by_value, (
        f"tag.value:{wanted} returned the queue whose {left_key!r} tag is {unwanted!r}"
    )


def _settled(found, expected):
    """found once it holds every expected ARN, so the caller can assert it is exactly that."""
    return found if expected <= found else None


def _hits(rex, view, query):
    """Every ARN Search returns for query through view, following NextToken to the end."""
    arns, token = set(), None
    while True:
        extra = {"NextToken": token} if token else {}
        page = rex.search(QueryString=query, ViewArn=view, MaxResults=100, **extra)
        arns.update(item["Arn"] for item in page["Resources"])
        token = page.get("NextToken")
        if not token:
            return arns


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, probe, what, budget_s=240.0):
    """Return probe()'s first truthy answer, reading first and then every 2 s; raise on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 45.0))
    last = None
    while True:
        last = probe()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last answer {last!r}")
        time.sleep(2.0)


def _index_state(rex):
    try:
        return rex.get_index().get("State")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_index(ctx, rex, arn):
    """Delete the index this check created and wait until the Region reports none."""
    try:
        rex.delete_index(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(ctx, lambda: _index_state(rex) in (None, "DELETED"), "the index to be deleted", 180.0)


def _ensure_index(ctx, rex):
    """Use the Region's one index, creating it when there is none; only a created one is deleted."""
    state = _index_state(rex)
    if state == "DELETING":
        _wait_for(ctx, lambda: _index_state(rex) in (None, "DELETED"), "a deleting index to go", 180.0)
        state = None
    if state in (None, "DELETED"):
        arn = rex.create_index(Tags={"sim2real": CHECK})["Arn"]
        ctx.on_cleanup(lambda a=arn: _remove_index(ctx, rex, a))
    _wait_for(ctx, lambda: _index_state(rex) == "ACTIVE", "the index to reach ACTIVE", 180.0)


def _new_view(ctx, rex, properties):
    arn = rex.create_view(
        ViewName=ctx.unique_name("sim2real-rexq-"),
        IncludedProperties=properties,
        Tags={"sim2real": CHECK},
    )["View"]["ViewArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: rex.delete_view(ViewArn=a), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:resource-explorer-2:{re.escape(ctx.region)}:{ctx.account}:view/sim2real-rexq-[^/]+/[0-9a-f-]+",
        arn,
    ), f"CreateView returned an ARN of unexpected shape: {arn!r}"
    return arn


def _new_queue(ctx, sqs, queue_tags):
    name = ctx.unique_name("sim2real-rexq-")
    kwargs = {"tags": queue_tags} if queue_tags else {}
    url = sqs.create_queue(QueueName=name, **kwargs)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert arn == f"arn:{arn.split(':')[1]}:sqs:{ctx.region}:{ctx.account}:{name}", (
        f"queue ARN {arn!r} does not name queue {name!r}"
    )
    return arn


def _token(ctx, prefix):
    """A run-unique alphanumeric word, so a filter on it can only match this run's queues."""
    return re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name(prefix))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

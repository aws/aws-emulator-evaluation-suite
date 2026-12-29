"""search-tag-key-filter-matches-any-value."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-tag-key-filter-matches-any-value"
GROUP = "search"
SERVICES = ["resource-explorer-2"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """A Search tag.key: filter returns every queue carrying that key whatever its value, and no
    queue tagged only under another key, while tag:key=value narrows to the one exact pair.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    sqs = ctx.client("sqs")
    _ensure_index(ctx, rex)
    view = _new_view(ctx, rex, [{"Name": "tags"}])

    shared_key = _token(ctx, "rexkey")
    other_key = _token(ctx, "rexother")
    first_value = _token(ctx, "rexval")
    second_value = _token(ctx, "rexval")
    key_first = _new_queue(ctx, sqs, {shared_key: first_value})
    key_second = _new_queue(ctx, sqs, {shared_key: second_value})
    other_only = _new_queue(ctx, sqs, {other_key: first_value})

    # The queue under the other key is the control that it is indexed with its tags at all.
    _wait_for(
        ctx, lambda: _hits(rex, view, f"tag.key:{other_key}") == {other_only},
        "the other-key queue to be searchable",
    )

    by_key = _wait_for(
        ctx, lambda: _settled(_hits(rex, view, f"tag.key:{shared_key}"), {key_first, key_second}),
        "both shared-key queues to be searchable",
    )
    assert by_key == {key_first, key_second}, (
        f"tag.key:{shared_key} should return both queues carrying the key with values "
        f"{first_value!r} and {second_value!r}; got {len(by_key)} ARN(s): {sorted(by_key)!r}"
    )
    assert other_only not in by_key, (
        f"tag.key:{shared_key} returned the queue tagged only under {other_key!r}: {sorted(by_key)!r}"
    )

    exact = _wait_for(
        ctx, lambda: _settled(_hits(rex, view, f"tag:{shared_key}={first_value}"), {key_first}),
        "the exact-pair queue to be searchable",
    )
    assert exact == {key_first}, (
        f"tag:{shared_key}={first_value} should return only the queue with that exact pair; "
        f"got {sorted(exact)!r}"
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

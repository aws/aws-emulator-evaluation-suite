"""list-resources-tag-filter-without-tags-view-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-tag-filter-without-tags-view-rejected"
GROUP = "negative-classes"
SERVICES = ["resource-explorer-2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """ListResources refuses a tag: filter with ValidationException once UpdateView drops the
    view's tags property, and lists the tagged queue again once the property is restored.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    sqs = ctx.client("sqs")
    _ensure_index(ctx, rex)
    view = _new_view(ctx, rex, [{"Name": "tags"}])

    key = _token(ctx, "rexkey")
    value = _token(ctx, "rexval")
    queue = _new_queue(ctx, sqs, {key: value})
    pair = f"tag:{key}={value}"

    before = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, pair), {queue}), "the tagged queue to be listed"
    )
    assert before == {queue}, f"{pair} should list only the tagged queue; got {sorted(before)!r}"

    stripped = rex.update_view(ViewArn=view, IncludedProperties=[])["View"]
    assert stripped["IncludedProperties"] == [], (
        f"UpdateView should clear the included properties; got {stripped['IncludedProperties']!r}"
    )
    _wait_for(
        ctx, lambda: rex.get_view(ViewArn=view)["View"]["IncludedProperties"] == [],
        "GetView to show the view without included properties",
    )

    refused = _refusal(lambda: rex.list_resources(
        ViewArn=view, Filters={"FilterString": pair}, MaxResults=10))
    expected = (
        "ValidationException",
        "The specified filter tag is not valid because it uses properties that are not "
        "included in the view.",
    )
    assert refused == expected, f"expected {expected!r} for {pair} on a tagless view, got {refused!r}"

    # The same view still answers a filter that needs no tags.
    by_id = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, f"id:{queue}"), {queue}),
        "the queue to be listed through its id: filter on the tagless view",
    )
    assert by_id == {queue}, f"an id: filter should still list the queue; got {sorted(by_id)!r}"

    restored = rex.update_view(ViewArn=view, IncludedProperties=[{"Name": "tags"}])["View"]
    assert [p["Name"] for p in restored["IncludedProperties"]] == ["tags"], (
        f"UpdateView should restore the tags property; got {restored['IncludedProperties']!r}"
    )
    after = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, pair), {queue}),
        "the tagged queue to be listed again",
    )
    assert after == {queue}, f"{pair} should list the queue again; got {sorted(after)!r}"


def _refusal(fn):
    """The (code, message) fn is refused with; an unexpected success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _settled(found, expected):
    """found once it holds every expected ARN, so the caller can assert it is exactly that."""
    return found if expected <= found else None


def _listed(rex, view, filter_string):
    """Every ARN ListResources returns for filter_string through view, to the last page."""
    arns, token = set(), None
    while True:
        extra = {"NextToken": token} if token else {}
        page = rex.list_resources(
            ViewArn=view, Filters={"FilterString": filter_string}, MaxResults=100, **extra
        )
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

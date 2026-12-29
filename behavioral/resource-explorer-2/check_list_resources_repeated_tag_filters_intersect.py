"""list-resources-repeated-tag-filters-intersect."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-repeated-tag-filters-intersect"
GROUP = "search"
SERVICES = ["resource-explorer-2"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """ListResources joins two tag: filters with AND, returning only the queue carrying both
    pairs, while two region: filters for one single-valued attribute match nothing.

    Reference: https://docs.aws.amazon.com/resource-explorer/latest/userguide/using-search-query-syntax.html
    """
    rex = ctx.client("resource-explorer-2")
    sqs = ctx.client("sqs")
    _ensure_index(ctx, rex)
    view = _new_view(ctx, rex, [{"Name": "tags"}])

    team = _token(ctx, "rexteam")
    stage = _token(ctx, "rexstage")
    word = _token(ctx, "rexword")
    both = _new_queue(ctx, sqs, {team: word, stage: word})
    team_only = _new_queue(ctx, sqs, {team: word})
    stage_only = _new_queue(ctx, sqs, {stage: word})

    by_team = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, f"tag:{team}={word}"), {both, team_only}),
        "the two team-tagged queues to be listed",
    )
    assert by_team == {both, team_only}, (
        f"tag:{team}={word} should list the two queues carrying it; got {sorted(by_team)!r}"
    )
    by_stage = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, f"tag:{stage}={word}"), {both, stage_only}),
        "the two stage-tagged queues to be listed",
    )
    assert by_stage == {both, stage_only}, (
        f"tag:{stage}={word} should list the two queues carrying it; got {sorted(by_stage)!r}"
    )

    joined = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, f"tag:{team}={word} tag:{stage}={word}"), {both}),
        "the queue carrying both tags to be listed",
    )
    assert joined == {both}, (
        f"two tag: filters should list only the queue carrying both pairs; got {sorted(joined)!r}"
    )

    # A queue lives in exactly one Region, so a second region: filter empties the result. The
    # second value is only a filter operand: any Region code other than the run's own works.
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    one_region = _wait_for(
        ctx, lambda: _settled(_listed(rex, view, f"tag.key:{team} region:{ctx.region}"),
                              {both, team_only}),
        "the team-keyed queues to be listed in the run's Region",
    )
    assert one_region == {both, team_only}, (
        f"tag.key:{team} region:{ctx.region} should list both team-keyed queues; "
        f"got {sorted(one_region)!r}"
    )
    two_regions = _listed(rex, view, f"tag.key:{team} region:{ctx.region} region:{elsewhere}")
    assert two_regions == set(), (
        f"region:{ctx.region} region:{elsewhere} should match nothing; got {sorted(two_regions)!r}"
    )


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

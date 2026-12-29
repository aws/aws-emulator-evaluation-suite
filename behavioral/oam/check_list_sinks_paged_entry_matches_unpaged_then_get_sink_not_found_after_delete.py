"""list-sinks-paged-entry-matches-unpaged-then-get-sink-not-found-after-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sinks-paged-entry-matches-unpaged-then-get-sink-not-found-after-delete"
GROUP = "pagination"
SERVICES = ["oam"]


def _make_sink(oam, name):
    """CreateSink, waiting out a sink another caller holds in this Region (one sink per Region)."""
    delay = 2.0
    for attempt in range(10):
        try:
            return oam.create_sink(Name=name, Tags={"sim2real": CHECK})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceQuotaExceededException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _drop_sink(oam, arn):
    try:
        oam.delete_sink(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _list_all(ctx, oam, **extra):
    """Every ListSinks item, following NextToken until none comes back."""
    items, token = [], None
    while True:
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError("ran out of time following ListSinks NextToken")
        kwargs = dict(extra)
        if token:
            kwargs["NextToken"] = token
        page = oam.list_sinks(**kwargs)
        items.extend(page["Items"])
        token = page.get("NextToken")
        if not token:
            return items


def _await_get_refused(ctx, oam, arn):
    """GetSink until it refuses the deleted sink, bounded; a read that still succeeds at the end fails."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        try:
            got = oam.get_sink(Identifier=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"GetSink still returned the deleted sink: {got!r}")
        time.sleep(2.0)


def _wait_for(ctx, read, done, what):
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {cap:.0f}s; last read {got!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:oam-sink")
def run(ctx) -> None:
    """ListSinks read at MaxResults=1 holds the new sink exactly once with the same entry as the unpaged
    list; after DeleteSink the sink leaves the list and GetSink refuses it with ResourceNotFoundException.
    """
    oam = ctx.client("oam")
    name = ctx.unique_name("sim2real-oampage-")
    sink = _make_sink(oam, name)
    arn = sink["Arn"]
    ctx.on_cleanup(lambda a=arn: _drop_sink(oam, a))

    unpaged = _wait_for(
        ctx,
        lambda: _list_all(ctx, oam),
        lambda items: any(i["Arn"] == arn for i in items),
        "the new sink did not appear in ListSinks",
    )
    unpaged_own = [i for i in unpaged if i["Arn"] == arn]
    assert len(unpaged_own) == 1, f"unpaged ListSinks holds the sink {len(unpaged_own)} times: {unpaged_own!r}"

    paged_own = [i for i in _list_all(ctx, oam, MaxResults=1) if i["Arn"] == arn]
    assert paged_own == unpaged_own, f"MaxResults=1 entries {paged_own!r} differ from unpaged entry {unpaged_own!r}"
    assert paged_own[0]["Name"] == name, f"paged entry Name is {paged_own[0]['Name']!r}, sent {name!r}"

    oam.delete_sink(Identifier=arn)
    _wait_for(
        ctx,
        lambda: _list_all(ctx, oam, MaxResults=1),
        lambda items: all(i["Arn"] != arn for i in items),
        "the deleted sink stayed in ListSinks",
    )
    code, message = _await_get_refused(ctx, oam, arn)
    assert code == "ResourceNotFoundException", f"GetSink on the deleted sink raised {code!r}"
    assert message == "Resource not found.", f"GetSink on the deleted sink said {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

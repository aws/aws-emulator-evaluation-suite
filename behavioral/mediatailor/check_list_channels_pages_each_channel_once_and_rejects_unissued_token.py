"""list-channels-pages-each-channel-once-and-rejects-unissued-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-pages-each-channel-once-and-rejects-unissued-token"
GROUP = "channel-listing"
SERVICES = ["mediatailor"]

_UNISSUED_TOKEN = "c2ltMnJlYWwtdW5pc3N1ZWQtdG9rZW4"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _pages(mt, size: int | None, deadline: float) -> list:
    """Each page's channel names, following NextToken until it is absent."""
    pages, token = [], None
    while True:
        kwargs = {}
        if size is not None:
            kwargs["MaxResults"] = size
        if token:
            kwargs["NextToken"] = token
        page = mt.list_channels(**kwargs)
        pages.append([c["ChannelName"] for c in page["Items"]])
        token = page.get("NextToken")
        if not token:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"paging did not end before the deadline after {len(pages)} pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Paging ListChannels two at a time returns every channel of this run exactly once and as
    the unpaged list does, while a NextToken the service never issued is refused.
    """
    mt = ctx.client("mediatailor")
    names = set()
    for idx in range(3):
        name = ctx.unique_name(f"sim2real-mt-ch{idx}-")
        mt.create_channel(
            ChannelName=name,
            Outputs=[{"ManifestName": "index", "SourceGroup": "hls-main",
                      "HlsPlaylistSettings": {"ManifestWindowSeconds": 60}}],
            PlaybackMode="LOOP",
            Tier="BASIC",
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: mt.delete_channel(ChannelName=n), "NotFoundException"
        ))
        names.add(name)

    # A new channel may take a moment to appear in the account's listing.
    deadline = _deadline(ctx, 60.0)
    while True:
        unpaged = [n for p in _pages(mt, None, deadline) for n in p]
        if names <= set(unpaged):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the unpaged list never showed all 3 channels; missing {sorted(names - set(unpaged))!r}"
            )
        time.sleep(1.0)
    unpaged_own = sorted(n for n in unpaged if n in names)
    assert unpaged_own == sorted(names), f"the unpaged list repeats a channel: {unpaged_own!r}"

    pages = _pages(mt, 2, _deadline(ctx, 120.0))
    oversized = [p for p in pages if len(p) > 2]
    assert not oversized, f"MaxResults=2 returned pages larger than 2: {[len(p) for p in oversized]!r}"
    joined_own = [n for p in pages for n in p if n in names]
    assert sorted(joined_own) == sorted(names), (
        f"MaxResults=2 paging returned this run's channels as {sorted(joined_own)!r}, "
        f"expected each of {sorted(names)!r} exactly once"
    )

    got = _refusal(lambda: mt.list_channels(MaxResults=1, NextToken=_UNISSUED_TOKEN))
    assert got == ("BadRequestException", "Invalid pagination token."), (
        f"an unissued NextToken was refused with {got!r}"
    )

    # The legal neighbour: the same request carrying a token the service issued is served.
    first = mt.list_channels(MaxResults=1)
    issued = first.get("NextToken")
    assert issued, f"a one-item page over at least 3 channels carried no NextToken: {first!r}"
    second = mt.list_channels(MaxResults=1, NextToken=issued)
    assert len(second["Items"]) == 1, (
        f"the page after an issued token held {len(second['Items'])} channels, expected 1"
    )
    assert second["Items"][0]["ChannelName"] != first["Items"][0]["ChannelName"], (
        "the page after an issued token repeated the first page's channel"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

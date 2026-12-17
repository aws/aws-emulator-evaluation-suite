"""list-channels-small-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-small-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["mediapackagev2"]


def _missing_ok(undo):
    """A cleanup that treats only ResourceNotFoundException as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _pages(mp, group: str, size=None) -> list:
    """Every page of ListChannels for ``group``, each as the list of channel names it held."""
    pages, token = [], None
    for _ in range(20):
        kwargs = {"ChannelGroupName": group}
        if size is not None:
            kwargs["MaxResults"] = size
        if token:
            kwargs["NextToken"] = token
        answer = mp.list_channels(**kwargs)
        pages.append([item["ChannelName"] for item in answer["Items"]])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListChannels with MaxResults={size} still paging after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListChannels paged with MaxResults 1 or 2 never exceeds the page size, and its pages
    concatenate to exactly the unpaged list of the group's channels with no name twice."""
    mp = ctx.client("mediapackagev2")
    group = ctx.unique_name("sim2real-mpv2-page-grp-")
    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_missing_ok(lambda: mp.delete_channel_group(ChannelGroupName=group)))

    made = []
    for label in ("north", "south", "east"):
        name = ctx.unique_name(f"sim2real-mpv2-page-{label}-")
        mp.create_channel(ChannelGroupName=group, ChannelName=name, Tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _missing_ok(lambda n=name: mp.delete_channel(ChannelGroupName=group, ChannelName=n))
        )
        made.append(name)

    deadline = time.monotonic() + 60
    while True:
        whole = [name for page in _pages(mp, group) for name in page]
        if set(made) <= set(whole):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"unpaged ListChannels showed {whole!r}, expected all of {made!r}")
        time.sleep(2)
    assert sorted(whole) == sorted(made), (
        f"the group's unpaged list was {sorted(whole)!r}, expected exactly {sorted(made)!r}"
    )

    for size in (1, 2):
        pages = _pages(mp, group, size)
        oversized = [page for page in pages if len(page) > size]
        assert not oversized, f"MaxResults={size} returned pages larger than the size: {oversized!r}"
        joined = [name for page in pages for name in page]
        assert len(joined) == len(set(joined)), (
            f"MaxResults={size} returned a channel on more than one page: {pages!r}"
        )
        assert sorted(joined) == sorted(whole), (
            f"MaxResults={size} pages joined to {sorted(joined)!r}, unpaged list was {sorted(whole)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

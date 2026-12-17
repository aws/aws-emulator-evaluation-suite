"""update-channel-unknown-or-deleted-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-channel-unknown-or-deleted-id-rejected"
GROUP = "state"
SERVICES = ["mediapackage"]


def _refusal(fn):
    """(Error.Code, Error.Message) of the refused call; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _discard_channel(mp, channel_id):
    """Delete the channel unless it is already gone."""
    try:
        mp.delete_channel(Id=channel_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _await_gone(mp, channel_id, budget_s):
    """Poll DescribeChannel until it refuses the id; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            mp.describe_channel(Id=channel_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeChannel still served the deleted channel after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateChannel changes a live channel's Description, but on an id never created, or on one
    already deleted, it is refused NotFoundException and no channel appears under that id."""
    mp = ctx.client("mediapackage")
    live_id = ctx.unique_name("sim2real-mpupd-")
    ghost_id = ctx.unique_name("sim2real-mpupd-none-")

    mp.create_channel(Id=live_id, Description="before", Tags={"sim2real": "update-refused"})
    ctx.on_cleanup(lambda cid=live_id: _discard_channel(mp, cid))

    updated = mp.update_channel(Id=live_id, Description="after")
    assert updated.get("Description") == "after", (
        f"UpdateChannel on the live channel answered Description {updated.get('Description')!r}"
    )
    read = mp.describe_channel(Id=live_id)
    assert read.get("Description") == "after", (
        f"DescribeChannel read Description {read.get('Description')!r} after the update"
    )

    got = _refusal(lambda: mp.update_channel(Id=ghost_id, Description="after"))
    assert got == ("NotFoundException", f"channel with id={ghost_id} not found"), (
        f"UpdateChannel on a never-created id answered {got!r}"
    )
    absent = _refusal(lambda: mp.describe_channel(Id=ghost_id))
    assert absent == ("NotFoundException", f"channel with id={ghost_id} not found"), (
        f"DescribeChannel after the refused update answered {absent!r}"
    )

    mp.delete_channel(Id=live_id)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    gone = _await_gone(mp, live_id, budget)
    assert gone == ("NotFoundException", f"channel with id={live_id} not found"), (
        f"DescribeChannel on the deleted channel answered {gone!r}"
    )
    dead = _refusal(lambda: mp.update_channel(Id=live_id, Description="revived"))
    assert dead == ("NotFoundException", f"channel with id={live_id} not found"), (
        f"UpdateChannel on the deleted channel answered {dead!r}"
    )
    still_gone = _refusal(lambda: mp.describe_channel(Id=live_id))
    assert still_gone == ("NotFoundException", f"channel with id={live_id} not found"), (
        f"the refused update on a deleted channel left it readable: {still_gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

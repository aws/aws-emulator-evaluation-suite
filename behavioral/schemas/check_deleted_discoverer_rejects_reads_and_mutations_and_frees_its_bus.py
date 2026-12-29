"""deleted-discoverer-rejects-reads-and-mutations-and-frees-its-bus."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-discoverer-rejects-reads-and-mutations-and-frees-its-bus"
GROUP = "state"
SERVICES = ["schemas"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once DeleteDiscoverer returns, the discoverer's id answers NotFoundException to describe,
    start and delete alike, and the bus it watched accepts a new discoverer under the same id.
    """
    events = ctx.client("events")
    schemas = ctx.client("schemas")
    bus = ctx.unique_name("sim2real-dgone-")
    marker = {"sim2real": CHECK}

    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "EventBusArn"
    ]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    old_id = schemas.create_discoverer(SourceArn=bus_arn, Description="to be deleted", Tags=marker)[
        "DiscovererId"
    ]
    ctx.on_cleanup(
        _teardown(lambda: schemas.delete_discoverer(DiscovererId=old_id), "NotFoundException")
    )
    id_form = rf"events-event-bus-{re.escape(bus)}"
    assert re.fullmatch(id_form, old_id), f"the discoverer got an id of unexpected form: {old_id!r}"

    # While the discoverer lives it can be stopped, and its bus takes no second discoverer.
    stopped = schemas.stop_discoverer(DiscovererId=old_id)
    assert stopped["State"] == "STOPPED", f"StopDiscoverer on a live discoverer gave {stopped!r}"
    held = _refusal(lambda: schemas.create_discoverer(SourceArn=bus_arn, Tags=marker))
    assert held == ("ConflictException", f"Discoverer {old_id} already exists."), (
        f"a second discoverer on a watched bus gave {held!r}"
    )

    schemas.delete_discoverer(DiscovererId=old_id)
    gone_message = f"Discoverer {old_id} does not exist."

    left = ctx.time_left()
    budget = 90.0 if left is None else max(10.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            schemas.describe_discoverer(DiscovererId=old_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeDiscoverer still served the deleted id after {budget}s")
        time.sleep(2)

    described = _refusal(lambda: schemas.describe_discoverer(DiscovererId=old_id))
    assert described == ("NotFoundException", gone_message), (
        f"DescribeDiscoverer on the deleted id gave {described!r}"
    )
    started = _refusal(lambda: schemas.start_discoverer(DiscovererId=old_id))
    assert started == ("NotFoundException", gone_message), (
        f"StartDiscoverer on the deleted id gave {started!r}"
    )
    deleted_again = _refusal(lambda: schemas.delete_discoverer(DiscovererId=old_id))
    assert deleted_again == ("NotFoundException", gone_message), (
        f"a second DeleteDiscoverer on the deleted id gave {deleted_again!r}"
    )

    # The bus is no longer held: a fresh discoverer on it is accepted and starts.
    new_id = None
    for attempt in range(8):
        try:
            new_id = schemas.create_discoverer(
                SourceArn=bus_arn, Description="replacement", Tags=marker
            )["DiscovererId"]
            break
        except ClientError as exc:
            # The bus's hold can outlive the delete briefly; it is released, then accepted.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert new_id is not None, "no replacement discoverer was created"
    ctx.on_cleanup(
        _teardown(lambda i=new_id: schemas.delete_discoverer(DiscovererId=i), "NotFoundException")
    )
    assert re.fullmatch(id_form, new_id), f"the replacement got an id of unexpected form: {new_id!r}"
    # A discoverer's id is derived from the bus it watches, so the freed id is issued again.
    assert new_id == old_id, (
        f"the replacement on the same bus got a {len(new_id)}-character id that differs from "
        f"the deleted discoverer's {len(old_id)}-character id"
    )

    deadline = time.monotonic() + budget
    while True:
        try:
            fresh = schemas.describe_discoverer(DiscovererId=new_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the replacement discoverer was not readable within {budget}s")
        time.sleep(2)
    assert (fresh["SourceArn"], fresh["State"], fresh["Description"]) == (
        bus_arn,
        "STARTED",
        "replacement",
    ), f"the replacement discoverer reads back as {fresh!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

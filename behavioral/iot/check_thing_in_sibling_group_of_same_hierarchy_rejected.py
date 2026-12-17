"""thing-in-sibling-group-of-same-hierarchy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-in-sibling-group-of-same-hierarchy-rejected"
GROUP = "thing-groups"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _memberships(iot, thing):
    """The group names ListThingGroupsForThing reports for ``thing``."""
    names, token = set(), None
    while True:
        page = iot.list_thing_groups_for_thing(
            thingName=thing, **({"nextToken": token} if token else {})
        )
        names.update(g["groupName"] for g in page.get("thingGroups", []))
        token = page.get("nextToken")
        if not token:
            return names


def _becomes(iot, thing, want, *, budget_s=60.0):
    """Poll until the thing's groups are exactly ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _memberships(iot, thing)
        if got == want:
            return
        assert time.monotonic() < deadline, f"thing groups stayed {sorted(got)!r}, not {sorted(want)!r}"
        time.sleep(2)


def _delete_parent(iot, name):
    """Delete a parent group, waiting out child deletes that have not finished yet."""
    for attempt in range(10):
        try:
            iot.delete_thing_group(thingGroupName=name)
            return
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt == 9 or "still child groups attached" not in message:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A thing in one child group cannot also join a sibling under the same parent, while a group
    of another hierarchy still accepts it; once it leaves the first child, the sibling accepts it.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/thing-groups.html
    """
    iot = ctx.client("iot")
    base = ctx.unique_name("sim2real-tghier-")
    parent, left, right, other = (f"{base}-{s}" for s in ("root", "left", "right", "other"))
    thing = f"{base}-thing"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    iot.create_thing_group(thingGroupName=parent, tags=tag)
    ctx.on_cleanup(_teardown(lambda g=parent: _delete_parent(iot, g), "ResourceNotFoundException"))
    for child in (left, right):
        iot.create_thing_group(thingGroupName=child, parentGroupName=parent, tags=tag)
        ctx.on_cleanup(_teardown(lambda g=child: iot.delete_thing_group(thingGroupName=g),
                                 "ResourceNotFoundException"))
    iot.create_thing_group(thingGroupName=other, tags=tag)
    ctx.on_cleanup(_teardown(lambda g=other: iot.delete_thing_group(thingGroupName=g),
                             "ResourceNotFoundException"))
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t),
                             "ResourceNotFoundException"))

    iot.add_thing_to_thing_group(thingGroupName=left, thingName=thing)
    _becomes(iot, thing, {left})

    code, message = _refusal(
        lambda: iot.add_thing_to_thing_group(thingGroupName=right, thingName=thing)
    )
    assert code == "InvalidRequestException", f"adding the thing to a sibling group answered {code!r}"
    assert message.startswith("Group ") and message.endswith(" are in the same hierarchy"), (
        f"the sibling-group refusal's message has another form: {message!r}"
    )
    assert _memberships(iot, thing) == {left}, "the refused add changed the thing's groups"
    members = iot.list_things_in_thing_group(thingGroupName=right).get("things", [])
    assert thing not in members, f"the refused sibling group lists the thing: {members!r}"

    iot.add_thing_to_thing_group(thingGroupName=other, thingName=thing)
    _becomes(iot, thing, {left, other})

    iot.remove_thing_from_thing_group(thingGroupName=left, thingName=thing)
    _becomes(iot, thing, {other})
    iot.add_thing_to_thing_group(thingGroupName=right, thingName=thing)
    _becomes(iot, thing, {other, right})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

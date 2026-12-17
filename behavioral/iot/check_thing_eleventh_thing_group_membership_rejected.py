"""thing-eleventh-thing-group-membership-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-eleventh-thing-group-membership-rejected"
GROUP = "thing-groups"
SERVICES = ["iot"]

_LIMIT = 10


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


def _groups_of(iot, thing):
    """Every group name ListThingGroupsForThing reports for ``thing``."""
    names, token = set(), None
    while True:
        page = iot.list_thing_groups_for_thing(
            thingName=thing, maxResults=25, **({"nextToken": token} if token else {})
        )
        names.update(g["groupName"] for g in page.get("thingGroups", []))
        token = page.get("nextToken")
        if not token:
            return names


def _membership_is(iot, thing, want, *, budget_s=60.0):
    """Poll until the thing's groups are exactly ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _groups_of(iot, thing)
        if got == want:
            return got
        assert time.monotonic() < deadline, (
            f"thing groups never became the expected {len(want)}: missing "
            f"{sorted(want - got)!r}, extra {sorted(got - want)!r}"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A thing joins at most ten static thing groups: the eleventh add is refused and leaves
    membership unchanged, and it succeeds once the thing has left one of the ten.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/thing-groups.html
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-tgcap-thing-")
    base = ctx.unique_name("sim2real-tgcap-")
    groups = [f"{base}-g{i:02d}" for i in range(_LIMIT + 1)]

    for group in groups:
        iot.create_thing_group(thingGroupName=group,
                               tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(lambda g=group: iot.delete_thing_group(thingGroupName=g),
                                 "ResourceNotFoundException"))
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t),
                             "ResourceNotFoundException"))

    first_ten, extra = groups[:_LIMIT], groups[_LIMIT]
    for group in first_ten:
        iot.add_thing_to_thing_group(thingGroupName=group, thingName=thing)
    _membership_is(iot, thing, set(first_ten))

    got = _refusal(lambda: iot.add_thing_to_thing_group(thingGroupName=extra, thingName=thing))
    assert got == (
        "InvalidRequestException", f"Thing cannot be associated with more than ({_LIMIT}) groups"
    ), (
        f"adding an eleventh group answered {got!r}"
    )
    assert _groups_of(iot, thing) == set(first_ten), "the refused add changed the thing's groups"
    members = iot.list_things_in_thing_group(thingGroupName=extra).get("things", [])
    assert thing not in members, f"the refused group lists the thing anyway: {members!r}"

    iot.remove_thing_from_thing_group(thingGroupName=first_ten[0], thingName=thing)
    _membership_is(iot, thing, set(first_ten[1:]))
    iot.add_thing_to_thing_group(thingGroupName=extra, thingName=thing)
    _membership_is(iot, thing, set(first_ten[1:]) | {extra})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

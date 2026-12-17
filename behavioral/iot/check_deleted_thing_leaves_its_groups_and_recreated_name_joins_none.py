"""deleted-thing-leaves-its-groups-and-recreated-name-joins-none."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-thing-leaves-its-groups-and-recreated-name-joins-none"
GROUP = "thing-lifecycle"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _all(call, key: str, **kwargs) -> list:
    """Every item under ``key`` across the nextToken pages of ``call``."""
    items: list = []
    while True:
        page = call(**kwargs)
        items += page.get(key, [])
        token = page.get("nextToken")
        if not token:
            return items
        kwargs["nextToken"] = token


def _converge(read, want, what: str, budget_s: float = 90.0):
    """Poll ``read()`` until it equals ``want``; the group listings are eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r} within {budget_s:.0f} s, got {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a thing drops it from its thing group and billing group, and a thing recreated
    under the same name starts in neither.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/thing-groups.html
    """
    iot = ctx.client("iot")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    group = ctx.unique_name("sim2real-behav-tgleave-")
    billing = ctx.unique_name("sim2real-behav-bgleave-")
    name = ctx.unique_name("sim2real-behav-tgleave-thing-")
    keeper = ctx.unique_name("sim2real-behav-tgleave-keep-")

    iot.create_thing_group(thingGroupName=group, tags=tag)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    iot.create_billing_group(billingGroupName=billing, tags=tag)
    ctx.on_cleanup(_teardown(lambda: iot.delete_billing_group(billingGroupName=billing), "ResourceNotFoundException"))
    for thing in (name, keeper):
        iot.create_thing(thingName=thing)
        ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t), "ResourceNotFoundException"))
        iot.add_thing_to_thing_group(thingGroupName=group, thingName=thing)
        iot.add_thing_to_billing_group(billingGroupName=billing, thingName=thing)

    def in_group():
        return sorted(_all(iot.list_things_in_thing_group, "things", thingGroupName=group))

    def in_billing():
        return sorted(_all(iot.list_things_in_billing_group, "things", billingGroupName=billing))

    both = sorted([name, keeper])
    _converge(in_group, both, "ListThingsInThingGroup before the delete")
    _converge(in_billing, both, "ListThingsInBillingGroup before the delete")

    iot.delete_thing(thingName=name)
    _converge(in_group, [keeper], "ListThingsInThingGroup after the delete")
    _converge(in_billing, [keeper], "ListThingsInBillingGroup after the delete")

    iot.create_thing(thingName=name)
    fresh = iot.describe_thing(thingName=name)
    assert "billingGroupName" not in fresh, (
        f"the recreated thing reads billing group {fresh.get('billingGroupName')!r}, expected none"
    )
    groups = _all(iot.list_thing_groups_for_thing, "thingGroups", thingName=name)
    assert groups == [], f"the recreated thing is in thing groups {groups!r}, expected none"
    kept = [g["groupName"] for g in _all(iot.list_thing_groups_for_thing, "thingGroups", thingName=keeper)]
    assert kept == [group], f"the untouched thing's groups read {kept!r}, expected [{group!r}]"
    _converge(in_group, [keeper], "ListThingsInThingGroup after the name is recreated")
    _converge(in_billing, [keeper], "ListThingsInBillingGroup after the name is recreated")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

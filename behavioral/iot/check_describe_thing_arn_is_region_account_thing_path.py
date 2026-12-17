"""describe-thing-arn-is-region-account-thing-path."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-thing-arn-is-region-account-thing-path"
GROUP = "thing"
SERVICES = ["iot"]


def _drop_thing(iot, name: str):
    """Delete the thing; only its own not-found answer counts as already gone."""

    def undo() -> None:
        try:
            iot.delete_thing(thingName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _drop_group(iot, name: str):
    """Delete the thing group; only its own not-found answer counts as already gone."""

    def undo() -> None:
        try:
            iot.delete_thing_group(thingGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _groups_of(iot, thing: str) -> list:
    pages = iot.get_paginator("list_thing_groups_for_thing").paginate(thingName=thing)
    return [g["groupName"] for page in pages for g in page["thingGroups"]]


def _poll(read, done, *, budget_s: float):
    """Read until ``done`` holds or the budget ends; returns the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeThing reports the ARN arn:aws:iot:<region>:<account>:thing/<name>, the same one
    CreateThing returned, and that ARN adds the thing to a thing group.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DescribeThing.html
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-arnform-")
    created = iot.create_thing(thingName=name, attributePayload={"attributes": {"shape": "arn"}})
    ctx.on_cleanup(_drop_thing(iot, name))

    expected = f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{name}"
    assert created["thingArn"] == expected, (
        f"CreateThing returned an ARN of {len(created['thingArn'])} chars that is not the "
        f"region/account/thing path built for this thing: {created['thingArn'] == expected!r}"
    )

    described = iot.describe_thing(thingName=name)
    assert described["thingArn"] == expected, (
        f"DescribeThing ARN differs from arn:aws:iot:<region>:<account>:thing/<name>; "
        f"prefix {described['thingArn'].split(':')[:3]!r}, "
        f"resource part {described['thingArn'].rsplit(':', 1)[-1] == 'thing/' + name!r}"
    )
    assert described["thingName"] == name, f"DescribeThing thingName {described['thingName']!r}"
    assert described["attributes"] == {"shape": "arn"}, (
        f"DescribeThing attributes {described['attributes']!r}"
    )

    # The documented ARN is a working handle: add the thing to a group by ARN and read it back.
    group = ctx.unique_name("sim2real-arnform-grp-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_drop_group(iot, group))
    iot.add_thing_to_thing_group(thingGroupArn=group_arn, thingArn=described["thingArn"])
    ctx.on_cleanup(
        lambda: iot.remove_thing_from_thing_group(thingGroupName=group, thingName=name)
    )
    memberships = _poll(lambda: _groups_of(iot, name), lambda got: got == [group], budget_s=60)
    assert memberships == [group], f"groups listed for the thing: {memberships!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

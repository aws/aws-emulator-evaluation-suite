"""list-thing-groups-entry-agrees-with-describe-thing-group."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-thing-groups-entry-agrees-with-describe-thing-group"
GROUP = "thing-groups"
SERVICES = ["iot"]


def _discard(iot, name):
    try:
        iot.delete_thing_group(thingGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _discard_parent(iot, name):
    """Delete a parent group once IoT no longer counts a child under it; bounded, with backoff."""
    for attempt in range(8):
        try:
            iot.delete_thing_group(thingGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            still_parent = "still child groups" in exc.response["Error"].get("Message", "")
            if code != "InvalidRequestException" or not still_parent or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))


def _entries(iot, **filters):
    """groupName -> groupArn for every ListThingGroups entry matching ``filters``."""
    out = {}
    for page in iot.get_paginator("list_thing_groups").paginate(**filters, PaginationConfig={"PageSize": 50}):
        for item in page["thingGroups"]:
            out[item["groupName"]] = item["groupArn"]
    return out


def _settle(read, want, label):
    deadline = time.monotonic() + 60
    while True:
        got = read()
        if set(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} listed {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListThingGroups entry names the group with the same groupName and groupArn that
    DescribeThingGroup returns, and filtering by parentGroup lists only that group's child."""
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-tgrel-")
    parent, child = f"{stem}-root", f"{stem}-leaf"
    iot.create_thing_group(thingGroupName=parent, tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=parent: _discard_parent(iot, n))
    iot.create_thing_group(
        thingGroupName=child, parentGroupName=parent, tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda n=child: _discard(iot, n))

    by_prefix = _settle(lambda: _entries(iot, namePrefixFilter=stem), {parent, child}, "the prefix filter")
    under_parent = _settle(lambda: _entries(iot, parentGroup=parent), {child}, "the parentGroup filter")

    for name in (parent, child):
        described = iot.describe_thing_group(thingGroupName=name)
        want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:thinggroup/{name}"
        assert described["thingGroupArn"] == want_arn, (
            f"DescribeThingGroup ARN has the wrong shape: {described['thingGroupArn']!r}"
        )
        assert described["thingGroupName"] == name, f"described name {described['thingGroupName']!r}, expected {name!r}"
        assert by_prefix[name] == described["thingGroupArn"], (
            f"groupArn for {name!r}: list {by_prefix[name]!r}, describe {described['thingGroupArn']!r}"
        )
    assert under_parent[child] == by_prefix[child], (
        f"the child's groupArn differs between filters: {under_parent[child]!r} vs {by_prefix[child]!r}"
    )
    child_meta = iot.describe_thing_group(thingGroupName=child)["thingGroupMetadata"]
    assert child_meta.get("parentGroupName") == parent, (
        f"the child's parentGroupName is {child_meta.get('parentGroupName')!r}, expected {parent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

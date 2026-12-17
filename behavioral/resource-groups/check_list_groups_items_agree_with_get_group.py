"""list-groups-items-agree-with-get-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-groups-items-agree-with-get-group"
GROUP = "listing"
SERVICES = ["resource-groups"]

_TYPE = "AWS::SQS::Queue"
_FIELDS = ("Criticality", "Description", "DisplayName", "GroupArn", "Owner")


def _gone_ok(undo):
    """Cleanup that runs ``undo()``; only the group's own NotFoundException counts as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _own_items(rg, filters, own):
    """``{GroupArn: GroupIdentifier}`` of this run's groups across every ListGroups page."""
    found, kw = {}, {}
    for _ in range(100):
        page = rg.list_groups(Filters=filters, **kw)
        for item in page["GroupIdentifiers"]:
            if item["GroupArn"] in own:
                assert item["GroupArn"] not in found, f"{item['GroupName']} listed twice"
                found[item["GroupArn"]] = item
        if not page.get("NextToken"):
            return found
        kw = {"NextToken": page["NextToken"]}
    raise AssertionError("ListGroups still returned a NextToken after 100 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListGroups item for this run's groups agrees with GetGroup on Criticality, Description,
    DisplayName, GroupArn and Owner, and the resource-type filter leaves out a group of another type.

    Reference: https://docs.aws.amazon.com/ARG/latest/APIReference/API_ListGroups.html
    """
    rg = ctx.client("resource-groups")
    tag_value = ctx.unique_name("v")

    def query(rtype):
        return {"Type": "TAG_FILTERS_1_0", "Query": json.dumps({
            "ResourceTypeFilters": [rtype],
            "TagFilters": [{"Key": "sim2real-list", "Values": [tag_value]}],
        })}

    def arn_of(made, name):
        arn = made["GroupArn"]
        want = rf"arn:aws[-a-z]*:resource-groups:{re.escape(ctx.region)}:{ctx.account}:group/{re.escape(name)}"
        assert re.fullmatch(want, arn), f"CreateGroup minted GroupArn of unexpected shape {arn!r}"
        return arn

    described = {}
    for i, text in enumerate(("front door queues", "archive sweep queues")):
        name = ctx.unique_name(f"sim2real-rglist{i}-")
        made = rg.create_group(Name=name, Description=text, ResourceQuery=query(_TYPE),
                               Tags={"sim2real": name})["Group"]
        ctx.on_cleanup(_gone_ok(lambda n=name: rg.delete_group(Group=n)))
        described[arn_of(made, name)] = (name, text)
    other = ctx.unique_name("sim2real-rglistx-")
    made = rg.create_group(Name=other, Description="topics", ResourceQuery=query("AWS::SNS::Topic"),
                           Tags={"sim2real": other})["Group"]
    ctx.on_cleanup(_gone_ok(lambda: rg.delete_group(Group=other)))
    other_arn = arn_of(made, other)

    own = set(described) | {other_arn}
    filters = [{"Name": "resource-type", "Values": [_TYPE]}]
    deadline = time.monotonic() + 60
    while True:
        items = _own_items(rg, filters, own)
        if set(items) == set(described):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"resource-type filter lists {sorted(i['GroupName'] for i in items.values())!r} "
                f"of this run's groups, expected {sorted(n for n, _ in described.values())!r}"
            )
        time.sleep(2)

    for arn, item in items.items():
        name, text = described[arn]
        assert (item["GroupName"], item.get("Description")) == (name, text), (
            f"ListGroups item reads {item!r}, the create set name {name!r} and {text!r}"
        )
        got = rg.get_group(Group=arn)["Group"]
        assert got["Name"] == item["GroupName"], (
            f"GetGroup by the listed ARN named {got['Name']!r}, the list said {item['GroupName']!r}"
        )
        for field in _FIELDS:
            assert item.get(field) == got.get(field), (
                f"{name}: ListGroups {field}={item.get(field)!r} but GetGroup {field}={got.get(field)!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

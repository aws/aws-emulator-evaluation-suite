"""create-placement-group-response-matches-the-described-group-per-strategy."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-placement-group-response-matches-the-described-group-per-strategy"
GROUP = "placement-groups"
SERVICES = ["ec2"]

# Strategy-specific request members; each group is created once with exactly these.
_VARIANTS = {
    "cluster": {"Strategy": "cluster"},
    "spread": {"Strategy": "spread", "SpreadLevel": "rack"},
    "partition": {"Strategy": "partition", "PartitionCount": 3},
}
_FIELDS = ("GroupName", "GroupId", "GroupArn", "Strategy", "State")


def _gone(fn, *codes):
    """A cleanup that runs ``fn`` and accepts only the group's own not-found codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _described(ec2, group_id):
    """The one group DescribePlacementGroups returns for ``group_id`` once it is available."""
    deadline = time.monotonic() + 60
    while True:
        found = ec2.describe_placement_groups(GroupIds=[group_id])["PlacementGroups"]
        assert len(found) == 1, f"describe by id {group_id!r} returned {len(found)} groups"
        if found[0]["State"] == "available":
            return found[0]
        assert time.monotonic() < deadline, f"group stayed {found[0]['State']!r} for 60 s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """CreatePlacementGroup answers each strategy with a PlacementGroup whose name, id, ARN and
    strategy are the ones DescribePlacementGroups then reads for that id, along with the
    partition count and spread level sent; once deleted, the name is unknown to a describe.
    """
    ec2 = ctx.client("ec2")
    made = {}
    for label, members in _VARIANTS.items():
        name = ctx.unique_name(f"sim2real-pgresp-{label}-")
        answer = ec2.create_placement_group(
            GroupName=name,
            TagSpecifications=[{"ResourceType": "placement-group",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
            **members,
        )
        ctx.on_cleanup(_gone(lambda n=name: ec2.delete_placement_group(GroupName=n),
                             "InvalidPlacementGroup.Unknown"))
        made[label] = (name, answer["PlacementGroup"])

    ids = set()
    for label, (name, pg) in made.items():
        missing = [f for f in _FIELDS if f not in pg]
        assert not missing, f"{label}: the response PlacementGroup lacks {missing}: {pg!r}"
        assert pg["GroupName"] == name, f"{label}: response GroupName {pg['GroupName']!r}"
        assert pg["Strategy"] == _VARIANTS[label]["Strategy"], (
            f"{label}: response Strategy {pg['Strategy']!r}"
        )
        assert pg["State"] in ("pending", "available"), f"{label}: response State {pg['State']!r}"
        assert re.fullmatch(r"pg-[0-9a-f]{17}", pg["GroupId"]), (
            f"{label}: response GroupId is not a pg- id: {pg['GroupId']!r}"
        )
        arn = rf"arn:aws[a-z-]*:ec2:{re.escape(ctx.region)}:{ctx.account}:placement-group/"
        assert re.fullmatch(arn + re.escape(name), pg["GroupArn"]), (
            f"{label}: response GroupArn does not name this account, region and group: "
            f"{pg['GroupArn']!r}"
        )
        ids.add(pg["GroupId"])

        read = _described(ec2, pg["GroupId"])
        for field in ("GroupName", "GroupId", "GroupArn", "Strategy"):
            assert read.get(field) == pg[field], (
                f"{label}: described {field} {read.get(field)!r} differs from the response "
                f"{pg[field]!r}"
            )
        tag_values = {t["Key"]: t["Value"] for t in read.get("Tags", [])}
        assert tag_values.get("sim2real") == CHECK, f"{label}: described tags {read.get('Tags')!r}"

        for field, sent in _VARIANTS[label].items():
            assert read.get(field) == sent, (
                f"{label}: described {field} {read.get(field)!r}, the request sent {sent!r}"
            )

    assert len(ids) == len(_VARIANTS), f"the groups share GroupIds: {sorted(ids)}"
    assert made["partition"][1].get("PartitionCount") == 3, (
        f"partition response PartitionCount {made['partition'][1].get('PartitionCount')!r}"
    )
    assert made["spread"][1].get("SpreadLevel") == "rack", (
        f"spread response SpreadLevel {made['spread'][1].get('SpreadLevel')!r}"
    )

    name, pg = made["cluster"]
    ec2.delete_placement_group(GroupName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            left = ec2.describe_placement_groups(GroupNames=[name])["PlacementGroups"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            break
        assert time.monotonic() < deadline, f"deleted group still described as {left!r}"
        time.sleep(2)
    code, message = got
    assert code == "InvalidPlacementGroup.Unknown", f"describing the deleted group gave {got!r}"
    assert message == f"The Placement Group '{name}' is unknown.", (
        f"describing the deleted group gave the message {message!r}"
    )
    again = _refusal(lambda: ec2.delete_placement_group(GroupName=name))
    # DeletePlacementGroup words the same refusal in lower case.
    code, message = again
    assert code == "InvalidPlacementGroup.Unknown", f"deleting the deleted group gave {again!r}"
    assert message == f"The placement group '{name}' is unknown.", (
        f"deleting the deleted group gave the message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""list-thing-types-item-agrees-with-describe-through-deprecation."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-thing-types-item-agrees-with-describe-through-deprecation"
GROUP = "relation"
SERVICES = ["iot"]

_SHARED = ("thingTypeName", "thingTypeArn", "thingTypeProperties", "thingTypeMetadata")


def _retire_thing_type(iot, name: str, budget_s: float = 420.0) -> None:
    """Deprecate, then delete once the service's post-deprecation hold has passed."""
    try:
        iot.deprecate_thing_type(thingTypeName=name, undoDeprecate=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            iot.delete_thing_type(thingTypeName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # DeleteThingType answers InvalidRequestException until five minutes after deprecation.
            if code != "InvalidRequestException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _listed(iot, name: str) -> dict | None:
    """The ListThingTypes item for ``name``, filtered by name and read across pages."""
    token = None
    for _ in range(20):
        kwargs = {"thingTypeName": name}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_thing_types(**kwargs)
        for item in page.get("thingTypes", []):
            if item["thingTypeName"] == name:
                return item
        token = page.get("nextToken")
        if not token:
            return None
    raise AssertionError("ListThingTypes still paging after 20 pages for one name")


def _agree(iot, name: str, predicate, budget_s: float = 60.0) -> tuple[dict, dict]:
    """Poll until the listed item satisfies ``predicate`` and matches DescribeThingType."""
    deadline = time.monotonic() + budget_s
    while True:
        item = _listed(iot, name)
        desc = iot.describe_thing_type(thingTypeName=name)
        if item and predicate(item) and all(item.get(k) == desc.get(k) for k in _SHARED):
            return item, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"list item {item!r} never agreed with describe {desc!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one thing type, the ListThingTypes item and DescribeThingType agree on name, ARN,
    properties and metadata, both when created and after the type is deprecated.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-tt-rel-")
    props = {
        "thingTypeDescription": "sensor family for list and describe agreement",
        "searchableAttributes": ["model", "site"],
    }
    made = iot.create_thing_type(
        thingTypeName=name, thingTypeProperties=props,
        tags=[{"Key": "sim2real", "Value": "thing-type-relation"}],
    )
    ctx.on_cleanup(lambda n=name: _retire_thing_type(iot, n))

    item, desc = _agree(iot, name, lambda i: True)
    assert desc["thingTypeArn"] == made["thingTypeArn"], (
        f"describe ARN {desc['thingTypeArn']!r} is not the create ARN {made['thingTypeArn']!r}"
    )
    got_props = item["thingTypeProperties"]
    assert got_props.get("thingTypeDescription") == props["thingTypeDescription"], (
        f"listed description is {got_props.get('thingTypeDescription')!r}"
    )
    assert sorted(got_props.get("searchableAttributes", [])) == sorted(props["searchableAttributes"]), (
        f"listed searchableAttributes are {got_props.get('searchableAttributes')!r}"
    )
    meta = item["thingTypeMetadata"]
    assert meta.get("deprecated") is False, f"a new thing type lists deprecated={meta.get('deprecated')!r}"
    assert "deprecationDate" not in meta, f"a new thing type lists deprecationDate {meta!r}"

    iot.deprecate_thing_type(thingTypeName=name, undoDeprecate=False)
    item2, desc2 = _agree(iot, name, lambda i: i["thingTypeMetadata"].get("deprecated") is True)
    meta2 = item2["thingTypeMetadata"]
    assert "deprecationDate" in meta2, f"a deprecated type lists no deprecationDate: {meta2!r}"
    assert meta2["creationDate"] == meta["creationDate"], (
        f"deprecation moved creationDate from {meta['creationDate']!r} to {meta2['creationDate']!r}"
    )
    assert item2["thingTypeProperties"] == got_props, (
        f"deprecation changed the listed properties to {item2['thingTypeProperties']!r}"
    )
    assert desc2["thingTypeMetadata"] == meta2, (
        f"describe metadata {desc2['thingTypeMetadata']!r} differs from listed {meta2!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

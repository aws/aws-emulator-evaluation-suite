"""thing-type-create-properties-read-back-member-by-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-type-create-properties-read-back-member-by-member"
GROUP = "thing-type"
SERVICES = ["iot"]

_TYPE_DELETE_BUDGET_S = 450
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _retire_type(iot, name):
    """Deprecate, then delete once IoT allows it: deletion is refused for 5 minutes after deprecation."""
    try:
        iot.deprecate_thing_type(thingTypeName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _TYPE_DELETE_BUDGET_S
    for _ in range(12):
        try:
            iot.delete_thing_type(thingTypeName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException" or time.monotonic() > deadline:
                raise
        # poll-interval: deletion opens 5 minutes after deprecation, so a fast retry only adds calls
        time.sleep(40)
    raise AssertionError(f"thing type not deletable within {_TYPE_DELETE_BUDGET_S} s of deprecation")


def _canon(member, value):
    """A member's value with its list order removed: AWS keeps the members, not their order."""
    if member == "searchableAttributes" and isinstance(value, list):
        return sorted(value)
    if member == "mqtt5Configuration" and isinstance(value, dict):
        rows = value.get("propagatingAttributes", [])
        return {"propagatingAttributes": sorted(rows, key=lambda r: sorted(r.items()))}
    return value


def _listed(iot, name):
    """ListThingTypes items filtered to ``name``, every page followed."""
    found, token = [], None
    for _ in range(20):
        kwargs = {"thingTypeName": name}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_thing_types(**kwargs)
        found += [t for t in page["thingTypes"] if t["thingTypeName"] == name]
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListThingTypes kept issuing tokens after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every thingTypeProperties member CreateThingType sets reads back unchanged from
    DescribeThingType and ListThingTypes, and the type starts out not deprecated.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-ttrb-")
    props = {
        "thingTypeDescription": "sensor gateway, revision B",
        "searchableAttributes": ["serial", "firmware", "site"],
        "mqtt5Configuration": {
            "propagatingAttributes": [
                {"userPropertyKey": "serialNo", "thingAttribute": "serial"},
                {"userPropertyKey": "client", "connectionAttribute": "iot:ClientId"},
            ]
        },
    }
    created = iot.create_thing_type(
        thingTypeName=name,
        thingTypeProperties=props,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _retire_type(iot, n))
    assert created["thingTypeName"] == name, "CreateThingType echoed another name"
    want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:thingtype/{name}"
    assert created["thingTypeArn"] == want_arn, (
        f"CreateThingType's thingTypeArn is not the type ARN of the account and Region: "
        f"{created['thingTypeArn']!r}"
    )
    assert _UUID.fullmatch(created["thingTypeId"]), (
        f"CreateThingType's thingTypeId is not a UUID: {len(created['thingTypeId'])} characters"
    )

    described = iot.describe_thing_type(thingTypeName=name)
    assert described["thingTypeName"] == name, "DescribeThingType returned another name"
    assert described["thingTypeArn"] == created["thingTypeArn"], (
        "DescribeThingType's ARN differs from CreateThingType's"
    )
    assert described["thingTypeId"] == created["thingTypeId"], (
        "DescribeThingType's id differs from CreateThingType's"
    )
    got = described["thingTypeProperties"]
    for member, given in props.items():
        assert _canon(member, got.get(member)) == _canon(member, given), (
            f"{member}: created {given!r}, described {got.get(member)!r}"
        )
    meta = described["thingTypeMetadata"]
    assert meta.get("deprecated") is False, f"a new thing type reads as deprecated: {meta!r}"
    assert "deprecationDate" not in meta, f"a new thing type carries a deprecationDate: {meta!r}"

    deadline = time.monotonic() + 60
    while True:
        rows = _listed(iot, name)
        if rows:
            break
        assert time.monotonic() < deadline, "ListThingTypes never listed the new type in 60 s"
        time.sleep(2)
    assert len(rows) == 1, f"ListThingTypes listed the type {len(rows)} times"
    row = rows[0]
    assert row["thingTypeArn"] == created["thingTypeArn"], "ListThingTypes names another ARN"
    for member, given in props.items():
        listed = row["thingTypeProperties"].get(member)
        assert _canon(member, listed) == _canon(member, given), (
            f"{member}: created {given!r}, listed {listed!r}"
        )
    assert row["thingTypeMetadata"].get("deprecated") is False, (
        f"ListThingTypes reports the new type as deprecated: {row['thingTypeMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

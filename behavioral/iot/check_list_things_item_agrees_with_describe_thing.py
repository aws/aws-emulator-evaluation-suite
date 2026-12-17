"""list-things-item-agrees-with-describe-thing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-things-item-agrees-with-describe-thing"
GROUP = "thing-registry-listing"
SERVICES = ["iot"]

# A deprecated thing type can be deleted only five minutes after its deprecation.
_TYPE_DELETE_BUDGET_S = 480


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


def _listed(iot, **filters) -> dict[str, dict]:
    """Every ListThings item for ``filters``, keyed by thing name, across all pages."""
    items: dict[str, dict] = {}
    kwargs = dict(filters)
    for _ in range(20):
        page = iot.list_things(**kwargs)
        for t in page.get("things", []):
            items[t["thingName"]] = t
        token = page.get("nextToken")
        if not token:
            return items
        kwargs["nextToken"] = token
    raise AssertionError(f"ListThings {filters!r} never ended after 20 pages")


def _settled(iot, want_versions: dict[str, int], **filters) -> dict[str, dict]:
    """Poll ListThings until it holds exactly ``want_versions``' things at those versions."""
    deadline = time.monotonic() + 90
    while True:
        items = _listed(iot, **filters)
        if {n: t.get("version") for n, t in items.items()} == want_versions:
            return items
        if time.monotonic() > deadline:
            seen = {n: t.get("version") for n, t in items.items()}
            raise AssertionError(f"ListThings {filters!r} settled on {seen!r}, not {want_versions!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _agree(iot, item: dict) -> dict:
    """The ListThings item and DescribeThing report the same members for one thing."""
    name = item["thingName"]
    desc = iot.describe_thing(thingName=name)
    for member in ("thingName", "thingArn", "version", "attributes", "thingTypeName"):
        assert desc.get(member) == item.get(member), (
            f"{name}: DescribeThing {member}={desc.get(member)!r}, ListThings {item.get(member)!r}"
        )
    return desc


def _delete_type(iot, type_name: str) -> None:
    """Delete a deprecated thing type, retrying its five-minute refusal within the budget."""
    deadline = time.monotonic() + _TYPE_DELETE_BUDGET_S
    pause = 2.0
    for _ in range(20):
        try:
            iot.delete_thing_type(thingTypeName=type_name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("thing type still refused deletion after 20 attempts")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListThings item and DescribeThing agree on thingName, thingArn, thingTypeName,
    attributes and version for typed and untyped things, after create and after an update.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-lt")
    type_name = f"{stem}-type"
    typed, plain = f"{stem}-typed", f"{stem}-plain"
    batch = stem.replace("-", "_")

    iot.create_thing_type(
        thingTypeName=type_name,
        # A typed thing is found by attribute only through its type's searchable attributes.
        thingTypeProperties={
            "thingTypeDescription": "registry listing agreement",
            "searchableAttributes": ["batch"],
        },
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _undo_type(n=type_name) -> None:
        iot.deprecate_thing_type(thingTypeName=n, undoDeprecate=False)
        _delete_type(iot, n)

    ctx.on_cleanup(_teardown(_undo_type, "ResourceNotFoundException"))

    iot.create_thing(
        thingName=typed,
        thingTypeName=type_name,
        attributePayload={"attributes": {"batch": batch, "colour": "amber"}},
    )
    ctx.on_cleanup(
        _teardown(lambda n=typed: iot.delete_thing(thingName=n), "ResourceNotFoundException")
    )
    iot.create_thing(thingName=plain, attributePayload={"attributes": {"batch": batch}})
    ctx.on_cleanup(
        _teardown(lambda n=plain: iot.delete_thing(thingName=n), "ResourceNotFoundException")
    )
    # Deprecation leaves existing things associated and starts the five-minute delete clock.
    iot.deprecate_thing_type(thingTypeName=type_name, undoDeprecate=False)

    by_attr = {"attributeName": "batch", "attributeValue": batch}
    items = _settled(iot, {typed: 1, plain: 1}, **by_attr)
    arn_prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/"
    for item in items.values():
        desc = _agree(iot, item)
        assert desc["thingArn"] == f"{arn_prefix}{item['thingName']}", (
            f"{item['thingName']}: thingArn has the wrong shape: {desc['thingArn']!r}"
        )
    assert items[typed].get("thingTypeName") == type_name, (
        f"typed thing listed with thingTypeName {items[typed].get('thingTypeName')!r}"
    )
    assert "thingTypeName" not in items[plain], (
        f"untyped thing listed with thingTypeName {items[plain].get('thingTypeName')!r}"
    )
    assert items[typed]["attributes"] == {"batch": batch, "colour": "amber"}, (
        f"typed thing listed with attributes {items[typed]['attributes']!r}"
    )

    iot.update_thing(
        thingName=typed,
        attributePayload={"attributes": {"batch": batch, "colour": "teal", "rack": "r7"}},
        expectedVersion=1,
    )
    items = _settled(iot, {typed: 2, plain: 1}, **by_attr)
    for item in items.values():
        _agree(iot, item)
    assert items[typed]["attributes"] == {"batch": batch, "colour": "teal", "rack": "r7"}, (
        f"after the update the typed thing lists attributes {items[typed]['attributes']!r}"
    )

    by_type = _settled(iot, {typed: 2}, thingTypeName=type_name)
    _agree(iot, by_type[typed])

    for name in (typed, plain):
        iot.delete_thing(thingName=name)
    _delete_type(iot, type_name)
    gone_thing = _refusal(lambda: iot.describe_thing(thingName=typed))
    gone_type = _refusal(lambda: iot.describe_thing_type(thingTypeName=type_name))
    dead_update = _refusal(
        lambda: iot.update_thing(
            thingName=typed, attributePayload={"attributes": {"colour": "ruby"}}
        )
    )
    # Each refusal names the missing resource; its message is matched on its fixed ends.
    code, message = gone_thing
    assert code == "ResourceNotFoundException", f"DescribeThing after delete gave code {code!r}"
    assert message.startswith("Thing ") and message.endswith(f"{typed} not found."), (
        f"DescribeThing after delete gave message {message!r}"
    )
    code, message = gone_type
    assert code == "ResourceNotFoundException", f"DescribeThingType after delete gave code {code!r}"
    assert message.startswith("Thing Type ") and message.endswith(f"{type_name} not found."), (
        f"DescribeThingType after delete gave message {message!r}"
    )
    code, message = dead_update
    assert code == "ResourceNotFoundException", f"UpdateThing after delete gave code {code!r}"
    assert message.startswith("Thing ") and message.endswith(f"{typed} not found."), (
        f"UpdateThing after delete gave message {message!r}"
    )
    _settled(iot, {}, thingTypeName=type_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

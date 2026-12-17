"""thing-type-create-response-identifies-the-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-type-create-response-identifies-the-type"
GROUP = "thing-type"
SERVICES = ["iot"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# DeleteThingType is refused until five minutes after DeprecateThingType.
_REMOVAL_TIMEOUT_S = 480.0


def _remove_types(iot, names: list[str]) -> None:
    """Deprecate every type at once, then delete each once its post-deprecation hold has passed."""
    for name in names:
        try:
            iot.deprecate_thing_type(thingTypeName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    stop = time.monotonic() + _REMOVAL_TIMEOUT_S
    pending = list(names)
    while pending:
        for name in list(pending):
            try:
                iot.delete_thing_type(thingTypeName=name)
                pending.remove(name)
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] == "ResourceNotFoundException":
                    pending.remove(name)
                elif err["Code"] != "InvalidRequestException" or time.monotonic() > stop:
                    raise
        if pending:
            # poll-interval: the hold is five minutes, so a read every 20 s is enough.
            time.sleep(20)


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_types(iot) -> dict[str, str]:
    """thingTypeName -> thingTypeArn over every ListThingTypes page."""
    found: dict[str, str] = {}
    for page in iot.get_paginator("list_thing_types").paginate():
        for entry in page.get("thingTypes", []):
            found[entry["thingTypeName"]] = entry["thingTypeArn"]
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateThingType answers the type's name, a fresh thingTypeId per type and the ARN that
    addresses it: Describe, List, tagging and a thing of that type all resolve those same values.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CreateThingType.html
    """
    iot = ctx.client("iot")
    first = ctx.unique_name("sim2real-ttid-a-")
    second = ctx.unique_name("sim2real-ttid-b-")
    ctx.on_cleanup(lambda: _remove_types(iot, [first, second]))

    made = {}
    for name in (first, second):
        made[name] = iot.create_thing_type(
            thingTypeName=name,
            thingTypeProperties={"thingTypeDescription": "sensor family"},
            tags=[{"Key": "sim2real", "Value": "iot-thing-type-ids"}])

    for name, reply in made.items():
        assert reply["thingTypeName"] == name, (
            f"CreateThingType answered name {reply['thingTypeName']!r} for {name!r}")
        want = f"arn:aws:iot:{ctx.region}:{ctx.account}:thingtype/{name}"
        assert reply["thingTypeArn"] == want, (
            f"CreateThingType answered ARN {reply['thingTypeArn']!r} for {name!r}, expected the "
            "thingtype ARN of that name in this account and Region")
        assert _UUID.fullmatch(reply["thingTypeId"] or ""), (
            f"CreateThingType answered thingTypeId {reply['thingTypeId']!r} for {name!r}, "
            "expected a lowercase hyphenated UUID")
    ids = {reply["thingTypeId"] for reply in made.values()}
    assert len(ids) == 2, f"two thing types were given the same thingTypeId: {sorted(ids)!r}"

    for name, reply in made.items():
        described = iot.describe_thing_type(thingTypeName=name)
        seen = (described["thingTypeName"], described["thingTypeId"], described["thingTypeArn"])
        assert seen == (name, reply["thingTypeId"], reply["thingTypeArn"]), (
            f"DescribeThingType for {name!r} reads {seen!r}, not the values CreateThingType answered")

    listed = _listed_types(iot)
    for name, reply in made.items():
        assert listed.get(name) == reply["thingTypeArn"], (
            f"ListThingTypes shows {name!r} with ARN {listed.get(name)!r}, "
            f"expected {reply['thingTypeArn']!r}")

    arn = made[first]["thingTypeArn"]
    iot.tag_resource(resourceArn=arn, tags=[{"Key": "role", "Value": "thermostat"}])
    tag_set = {t["Key"]: t["Value"] for t in iot.list_tags_for_resource(resourceArn=arn)["tags"]}
    assert tag_set == {"sim2real": "iot-thing-type-ids", "role": "thermostat"}, (
        f"the type addressed by its ARN carries tags {tag_set!r}")

    thing = ctx.unique_name("sim2real-ttid-thing-")
    iot.create_thing(thingName=thing, thingTypeName=first)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing),
                             "ResourceNotFoundException"))
    of_type = iot.describe_thing(thingName=thing)["thingTypeName"]
    assert of_type == first, f"the thing created with type {first!r} reads type {of_type!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

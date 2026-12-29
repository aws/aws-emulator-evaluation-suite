"""shadow-array-update-replaces-the-whole-array-and-keeps-null-elements."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shadow-array-update-replaces-the-whole-array-and-keeps-null-elements"
GROUP = "shadow-document"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _update(data, thing: str, state: dict) -> dict:
    out = data.update_thing_shadow(thingName=thing, payload=json.dumps({"state": state}).encode())
    return json.loads(out["payload"].read())


def _read(data, thing: str) -> dict:
    return json.loads(data.get_thing_shadow(thingName=thing)["payload"].read())


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A shadow array is one value: a shorter array replaces it whole while object siblings merge,
    the delta carries the whole desired array, and a null inside an array is kept, not a delete.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/device-shadow-document.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-shadow-array-")
    made = iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t),
                             "ResourceNotFoundException"))
    assert made["thingName"] == thing, f"CreateThing answered name {made['thingName']!r}"
    ctx.on_cleanup(_teardown(lambda t=thing: data.delete_thing_shadow(thingName=t),
                             "ResourceNotFoundException"))

    first = _update(data, thing, {"desired": {"colors": ["RED", "GREEN", "BLUE"], "mode": "eco",
                                              "fan": "on"}})
    assert first["version"] == 1, f"the first update answered version {first['version']!r}"

    second = _update(data, thing, {"desired": {"colors": ["RED"]}})
    assert second["version"] == 2, f"the second update answered version {second['version']!r}"
    doc = _read(data, thing)
    assert doc["version"] == 2, f"GetThingShadow read version {doc['version']!r}, expected 2"
    assert doc["state"]["desired"] == {"colors": ["RED"], "mode": "eco", "fan": "on"}, (
        f"desired read back as {doc['state']['desired']!r}; the array must be replaced whole "
        "and the untouched siblings kept"
    )

    third = _update(data, thing, {"reported": {"colors": ["RED", "GREEN"], "mode": "eco",
                                               "fan": "on"}})
    assert third["version"] == 3, f"the reported update answered version {third['version']!r}"
    doc = _read(data, thing)
    assert doc["state"].get("delta") == {"colors": ["RED"]}, (
        f"the delta read back as {doc['state'].get('delta')!r}, expected the whole desired array"
    )

    # A null member deletes that member; a null element is part of the array value.
    fourth = _update(data, thing, {"desired": {"colors": [None, "RED", "GREEN"], "fan": None}})
    assert fourth["version"] == 4, f"the fourth update answered version {fourth['version']!r}"
    doc = _read(data, thing)
    assert doc["version"] == 4, f"GetThingShadow read version {doc['version']!r}, expected 4"
    assert doc["state"]["desired"] == {"colors": [None, "RED", "GREEN"], "mode": "eco"}, (
        f"desired read back as {doc['state']['desired']!r}; expected the null element kept in "
        "colors and the fan member deleted"
    )
    assert doc["state"].get("delta") == {"colors": [None, "RED", "GREEN"]}, (
        f"the delta read back as {doc['state'].get('delta')!r}, expected the whole new array"
    )
    stamps = doc["metadata"]["desired"]["colors"]
    assert isinstance(stamps, list) and len(stamps) == 3 and all(
        isinstance(s, dict) and isinstance(s.get("timestamp"), int) for s in stamps), (
        f"the colors metadata is {stamps!r}; expected one timestamp entry per array element"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

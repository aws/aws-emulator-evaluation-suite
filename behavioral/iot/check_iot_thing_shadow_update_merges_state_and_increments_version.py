"""iot-thing-shadow-update-merges-state-and-increments-version."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-thing-shadow-update-merges-state-and-increments-version"
GROUP = "shadow-state"
SERVICES = ["iot"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateThingShadow merges into reported state, and null-deleting a reported leaf that still
    has a matching desired value reopens a delta carrying the desired value.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/device-shadow-document.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")

    thing = ctx.unique_name("sim2real-scn-iotthing-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: _delete_thing(iot, thing)))
    ctx.on_cleanup(_teardown(
        lambda: data.delete_thing_shadow(thingName=thing), "ResourceNotFoundException"
    ))

    data.update_thing_shadow(
        thingName=thing,
        payload=json.dumps({"state": {"reported": {"a": 1, "b": "x"}}}).encode(),
    )
    doc = _shadow(data, thing)
    assert doc["version"] == 1, f"the first shadow version should be 1, got {doc['version']!r}"
    assert doc["state"]["reported"] == {"a": 1, "b": "x"}, (
        f"the first reported state is {doc['state']['reported']!r}"
    )

    # A second update MERGES: the keys it does not mention survive.
    data.update_thing_shadow(
        thingName=thing, payload=json.dumps({"state": {"reported": {"c": True}}}).encode()
    )
    doc = _shadow(data, thing)
    assert doc["version"] == 2, f"the second update should make the version 2, got {doc['version']!r}"
    assert doc["state"]["reported"] == {"a": 1, "b": "x", "c": True}, (
        f"UpdateThingShadow must merge, not replace; reported state is "
        f"{doc['state']['reported']!r}"
    )

    # desired.b already agrees with the just-merged reported.b: no delta yet.
    data.update_thing_shadow(
        thingName=thing, payload=json.dumps({"state": {"desired": {"b": "x"}}}).encode()
    )
    doc = _shadow(data, thing)
    assert doc["version"] == 3, f"the third update should make the version 3, got {doc['version']!r}"
    assert "delta" not in doc["state"], (
        f"desired.b already agrees with reported.b; there must be no delta: {doc['state']!r}"
    )

    # Null-deleting reported.b removes the key and its metadata -- and because desired.b still
    # names a value, breaking that agreement must reopen a delta carrying the desired value.
    data.update_thing_shadow(
        thingName=thing, payload=json.dumps({"state": {"reported": {"b": None}}}).encode()
    )
    doc = _shadow(data, thing)
    assert doc["version"] == 4, f"the fourth update should make the version 4, got {doc['version']!r}"
    assert doc["state"]["reported"] == {"a": 1, "c": True}, (
        f"setting b to null must remove the key; reported state is {doc['state']['reported']!r}"
    )
    assert "b" not in doc["metadata"]["reported"], (
        f"the deleted key's metadata survived: {doc['metadata']['reported']!r}"
    )
    assert doc["state"]["delta"] == {"b": "x"}, (
        f"deleting the reported leaf that satisfied desired.b must reopen a delta carrying the "
        f"desired value for b; state is {doc['state']!r}"
    )
    assert "a" not in doc["state"]["delta"] and "c" not in doc["state"]["delta"], (
        f"a and c have no desired counterpart and must not appear in delta: "
        f"{doc['state']['delta']!r}"
    )


def _teardown(undo, *not_found: str):
    """Run undo(); only the resource's own not_found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shadow(data, thing: str) -> dict:
    """The classic shadow document, parsed."""
    return json.loads(data.get_thing_shadow(thingName=thing)["payload"].read())


def _delete_thing(iot, thing: str) -> None:
    """Detach every principal, then delete the thing."""
    for arn in iot.list_thing_principals(thingName=thing).get("principals") or []:
        iot.detach_thing_principal(thingName=thing, principal=arn)
    iot.delete_thing(thingName=thing)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

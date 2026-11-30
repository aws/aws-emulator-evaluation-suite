"""iot-named-shadow-isolated-from-classic-shadow."""

from __future__ import annotations

import json
import socket
import time
from urllib.parse import urlsplit

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-named-shadow-isolated-from-classic-shadow"
GROUP = "shadow-state"
SERVICES = ["iot"]

SHADOW_NAME = "sim2real-cfg"


def _ats_data_client(ctx):
    """An ``iot-data`` client bound to this account's own iot:Data-ATS host.

    The default-resolved host answers shadow operations with UnknownOperationException, and a
    newly minted account host takes a while to appear in DNS after DescribeEndpoint mints it, so
    wait for the record and widen the retry budget.
    """
    host = ctx.client("iot").describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    url = ctx.endpoint_url(host)
    dialled = urlsplit(url).hostname
    deadline = time.time() + 180
    last = None
    while time.time() < deadline:
        try:
            socket.getaddrinfo(dialled, 443)
            return ctx.client(
                "iot-data",
                endpoint_url=url,
                config=Config(retries={"max_attempts": 10, "mode": "standard"}),
            )
        except OSError as exc:
            last = exc
            time.sleep(3)
    raise AssertionError(f"the ATS endpoint {dialled!r} never resolved in DNS: {last!r}")


def _teardown(undo, *not_found: str):
    """``undo()`` where a failed delete raises; only ``not_found`` codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shadow(data, thing: str, shadow_name: str | None) -> dict:
    kwargs = {"thingName": thing}
    if shadow_name is not None:
        kwargs["shadowName"] = shadow_name
    return json.loads(data.get_thing_shadow(**kwargs)["payload"].read())


def _update(data, thing: str, shadow_name: str | None, reported: dict) -> None:
    kwargs = {"thingName": thing, "payload": json.dumps({"state": {"reported": reported}}).encode()}
    if shadow_name is not None:
        kwargs["shadowName"] = shadow_name
    data.update_thing_shadow(**kwargs)


def _list_named(data, thing: str) -> list[str]:
    """Every named shadow, paginated."""
    out: list[str] = []
    token = None
    while True:
        kwargs = {"thingName": thing}
        if token:
            kwargs["nextToken"] = token
        resp = data.list_named_shadows_for_thing(**kwargs)
        out.extend(resp.get("results") or [])
        token = resp.get("nextToken")
        if not token:
            return sorted(out)


def _error(fn) -> tuple[str, str]:
    """The AWS ``(code, message)`` raised by ``fn``; raises if the call unexpectedly succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A named shadow is a document with its own version counter and listing entry, independent
    of the classic shadow on the same thing — neither writes nor deletes on one touch the other.
    """
    iot = ctx.client("iot")
    data = _ats_data_client(ctx)

    thing = ctx.unique_name("sim2real-scn-iotthing-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(
        lambda: data.delete_thing_shadow(thingName=thing), "ResourceNotFoundException"
    ))
    ctx.on_cleanup(_teardown(
        lambda: data.delete_thing_shadow(thingName=thing, shadowName=SHADOW_NAME),
        "ResourceNotFoundException",
    ))

    _update(data, thing, None, {"classic": True, "rev": 1})
    classic_v1 = _shadow(data, thing, None)
    _update(data, thing, None, {"classic": True, "rev": 2})
    classic_before = _shadow(data, thing, None)
    assert classic_before["version"] == classic_v1["version"] + 1, (
        f"the classic shadow's own version went {classic_v1['version']!r} -> "
        f"{classic_before['version']!r}, expected exactly +1"
    )

    _update(data, thing, SHADOW_NAME, {"named": True})
    named = _shadow(data, thing, SHADOW_NAME)
    assert named["version"] == 1, (
        f"the named shadow is a separate document, so its first version is 1; got "
        f"{named['version']!r} — a document sharing the classic counter would have continued "
        f"from {classic_before['version']!r}"
    )
    assert named["state"]["reported"] == {"named": True}, f"the named shadow holds {named!r}"

    classic_after = _shadow(data, thing, None)
    assert classic_after["version"] == classic_before["version"], (
        f"the classic shadow's version moved from {classic_before['version']!r} to "
        f"{classic_after['version']!r} after a write to the NAMED shadow"
    )
    assert classic_after["state"]["reported"] == {"classic": True, "rev": 2}, (
        f"a named-shadow update changed the classic shadow's content: {classic_after['state']!r}"
    )

    listed = _list_named(data, thing)
    assert listed == [SHADOW_NAME], (
        f"ListNamedShadowsForThing returned {listed!r}, expected exactly {[SHADOW_NAME]!r} — the "
        f"classic shadow is unnamed and must never appear here"
    )

    # Deleting the named shadow removes exactly one document.
    data.delete_thing_shadow(thingName=thing, shadowName=SHADOW_NAME)
    assert _list_named(data, thing) == [], (
        f"named shadow {SHADOW_NAME!r} is still listed after its own delete"
    )
    code, message = _error(lambda: data.get_thing_shadow(thingName=thing, shadowName=SHADOW_NAME))
    assert code == "ResourceNotFoundException", (
        f"reading the deleted named shadow raised {code!r}, expected ResourceNotFoundException"
    )
    expected_message = f"No shadow exists with name: '{SHADOW_NAME}'"
    assert message == expected_message, (
        f"expected the exact message {expected_message!r}, got {message!r}"
    )

    still = _shadow(data, thing, None)
    assert still["state"]["reported"] == {"classic": True, "rev": 2}, (
        f"deleting the NAMED shadow removed or altered the CLASSIC one: {still['state']!r}"
    )
    assert still["version"] == classic_after["version"], (
        f"deleting the named shadow changed the classic shadow's version to {still['version']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

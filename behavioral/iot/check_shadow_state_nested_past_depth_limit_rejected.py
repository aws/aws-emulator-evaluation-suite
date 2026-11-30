"""shadow-state-nested-past-depth-limit-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "shadow-state-nested-past-depth-limit-rejected"
GROUP = "shadow"
SERVICES = ["iot"]

# Nesting limit of the desired or reported section, counted in JSON objects from the section's own value.
_MAX_DEPTH = 9


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the call's ClientError; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted, answer {answer!r}")


def _nest(levels: int, leaf: str) -> dict:
    """``levels`` nested objects whose innermost key ``k<levels>`` holds ``leaf``."""
    node: object = leaf
    for depth in range(levels, 0, -1):
        node = {f"k{depth}": node}
    return node  # type: ignore[return-value]


def _shadow(data, thing: str) -> dict:
    return json.loads(data.get_thing_shadow(thingName=thing)["payload"].read())


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateThingShadow stores a desired section nested exactly at the depth limit, refuses one level
    deeper with InvalidRequestException and its exact message, and leaves the stored document as it was.

    Reference: https://docs.aws.amazon.com/general/latest/gr/iot-core.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-shadow-depth-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t), "ResourceNotFoundException"))

    at_limit = {"state": {"desired": _nest(_MAX_DEPTH, "fits")}}
    data.update_thing_shadow(thingName=thing, payload=json.dumps(at_limit).encode())
    ctx.on_cleanup(
        _teardown(lambda t=thing: data.delete_thing_shadow(thingName=t), "ResourceNotFoundException")
    )
    stored = _shadow(data, thing)
    assert stored["version"] == 1, f"the at-limit update should make version 1, got {stored['version']!r}"
    assert stored["state"]["desired"] == at_limit["state"]["desired"], (
        f"the at-limit desired section was not stored as sent: {stored['state']['desired']!r}"
    )

    past_limit = {"state": {"desired": {"over": _nest(_MAX_DEPTH, "too-deep")}}}
    code, message = _refusal(
        lambda: data.update_thing_shadow(thingName=thing, payload=json.dumps(past_limit).encode())
    )
    assert (code, message) == (
        "InvalidRequestException",
        f"Json contains too many levels of nesting. Maximum allowed is {_MAX_DEPTH}.",
    ), (
        f"a desired section {_MAX_DEPTH + 1} levels deep answered {code!r}: {message!r}"
    )

    after = _shadow(data, thing)
    assert after["version"] == 1, f"the refused update moved the version to {after['version']!r}"
    assert "over" not in after["state"]["desired"], (
        f"the refused section was partly stored: keys {sorted(after['state']['desired'])!r}"
    )
    assert after["state"]["desired"] == at_limit["state"]["desired"], (
        f"the stored desired section changed after a refusal: {after['state']['desired']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

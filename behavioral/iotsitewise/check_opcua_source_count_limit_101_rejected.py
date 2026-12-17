"""opcua-source-count-limit-101-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opcua-source-count-limit-101-rejected"
GROUP = "limits"
SERVICES = ["iotsitewise"]

_NAMESPACE = "iotsitewise:opcuacollector:2"
_LIMIT = 100
_ID = re.compile(
    r"(?!00000000-0000-0000-0000-000000000000)"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _sources_document(count: int) -> str:
    """An OPC UA collector configuration naming ``count`` distinct servers on private addresses."""
    sources = []
    for i in range(count):
        sources.append({
            "name": f"plc-{i:03d}",
            "endpoint": {
                "endpointUri": f"opc.tcp://10.20.{i // 200}.{i % 200 + 1}:4840",
                "certificateTrust": {"type": "TrustAny"},
                "securityPolicy": "NONE",
                "messageSecurityMode": "NONE",
                "identityProvider": {"type": "Anonymous"},
                "nodeFilterRules": [],
            },
            "measurementDataStreamPrefix": f"/line/{i:03d}",
        })
    return json.dumps({"sources": sources})


def _read_source_names(sw, gateway_id: str) -> list[str]:
    """Source names in the gateway's stored collector configuration; empty while none is stored."""
    try:
        got = sw.describe_gateway_capability_configuration(
            gatewayId=gateway_id, capabilityNamespace=_NAMESPACE
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []
    return [s["name"] for s in json.loads(got["capabilityConfiguration"])["sources"]]


def _stored_source_names(sw, gateway_id: str, want: int, budget_s: float) -> list[str]:
    """Poll the stored collector configuration until it lists ``want`` sources; return their names."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _read_source_names(sw, gateway_id)
        if len(names) == want:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stored configuration never listed {want} sources; last read had {len(names)}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A gateway accepts an OPC UA collector configuration of 100 sources and refuses one of 101
    with LimitExceededException, keeping the 100-source configuration it already stored.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/endpoints-and-quotas.html
    """
    sw = ctx.client("iotsitewise")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    poll_s = max(10.0, min(90.0, left / 4))

    core_thing = ctx.unique_name("sim2real-opcua-core-").replace("-", "_")
    gateway_id = sw.create_gateway(
        gatewayName=ctx.unique_name("sim2real-opcua-gw-"),
        gatewayPlatform={"greengrassV2": {"coreDeviceThingName": core_thing}},
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(_teardown(lambda: sw.delete_gateway(gatewayId=gateway_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(gateway_id), f"CreateGateway answered gatewayId {gateway_id!r}"

    at_limit = sw.update_gateway_capability_configuration(
        gatewayId=gateway_id, capabilityNamespace=_NAMESPACE,
        capabilityConfiguration=_sources_document(_LIMIT),
    )
    assert at_limit["capabilityNamespace"] == _NAMESPACE, (
        f"the 100-source update answered namespace {at_limit['capabilityNamespace']!r}"
    )
    began = time.monotonic()
    stored = _stored_source_names(sw, gateway_id, _LIMIT, poll_s)
    apply_s = time.monotonic() - began
    assert stored == [f"plc-{i:03d}" for i in range(_LIMIT)], (
        f"stored source names differ from the 100 sent: first {stored[:3]!r}, last {stored[-3:]!r}"
    )

    code, message = _refusal(lambda: sw.update_gateway_capability_configuration(
        gatewayId=gateway_id, capabilityNamespace=_NAMESPACE,
        capabilityConfiguration=_sources_document(_LIMIT + 1),
    ))
    expected = f"Limit has been reached. Maximum allowed limit is : {_LIMIT}."
    assert (code, message) == ("LimitExceededException", expected), (
        f"a 101-source configuration was refused with {(code, message)!r}"
    )

    # Hold past the time the accepted document took to appear, so a late apply of the refused one shows.
    hold_until = time.monotonic() + min(60.0, max(10.0, 3 * apply_s))
    while True:
        after = _read_source_names(sw, gateway_id)
        assert after == stored, (
            f"after the refused update the stored configuration lists {len(after)} sources, "
            f"not the 100 accepted earlier"
        )
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

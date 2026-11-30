"""test-event-pattern-cidr-by-json-type-of-the-event-value."""

from __future__ import annotations

import ipaddress
import json

from behavioral_harness import tags

CHECK = "test-event-pattern-cidr-by-json-type-of-the-event-value"
GROUP = "test-event-pattern"
SERVICES = ["events"]

PREFIX = "198.51.100.0/25"


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A `cidr` operand matches a string address inside its prefix and an array holding one, while
    a JSON number, a null, a boolean, an object and an all-outside array never match.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    net = ipaddress.ip_network(PREFIX)
    inside = str(net.network_address + 17)
    outside = str(net.broadcast_address + 3)
    assert ipaddress.ip_address(inside) in net and ipaddress.ip_address(outside) not in net, (
        f"setup: {inside!r} must be inside and {outside!r} outside {PREFIX}"
    )
    pattern = {"detail": {"clientIp": [{"cidr": PREFIX}]}}

    # The legal neighbour of every non-string value: the same address as a JSON string.
    cases = [
        ("a string address inside the prefix", inside, True),
        ("an array with one element inside the prefix", [outside, inside], True),
        ("a string address outside the prefix", outside, False),
        ("the inside address as its 32-bit integer", int(ipaddress.ip_address(inside)), False),
        ("a JSON null", None, False),
        ("a JSON boolean", True, False),
        ("an object wrapping the inside address", {"v": inside}, False),
        ("an array whose elements are all outside", [outside, "203.0.113.4"], False),
    ]
    verdicts = {label: _verdict(events, pattern, value) for label, value, _ in cases}
    wrong = {
        label: {"value": value, "expected": want, "got": verdicts[label]}
        for label, value, want in cases
        if verdicts[label] is not want
    }
    assert not wrong, f"cidr {PREFIX} gave the wrong verdict for {json.dumps(wrong)}"


def _verdict(events, pattern: dict, value) -> bool:
    """TestEventPattern's Result for an event whose detail carries `clientIp = value`."""
    event = {
        "id": "4f1c3a52-7d0e-4b3a-9c61-0a2b3c4d5e6f",
        "source": "example.network",
        "detail-type": "Connection",
        "account": "111122223333",
        "region": "us-west-2",
        "time": "2024-03-01T12:00:00Z",
        "resources": [],
        "detail": {"clientIp": value},
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

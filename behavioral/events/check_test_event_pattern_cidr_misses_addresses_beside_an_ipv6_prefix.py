"""test-event-pattern-cidr-misses-addresses-beside-an-ipv6-prefix."""

from __future__ import annotations

import ipaddress
import json

from behavioral_harness import tags

CHECK = "test-event-pattern-cidr-misses-addresses-beside-an-ipv6-prefix"
GROUP = "test-event-pattern"
SERVICES = ["events"]

PREFIX = "2001:db8:42:a00::/56"


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An IPv6 `cidr` operand misses the addresses just below and above its prefix, the same
    prefix bits under a sibling /56, and an IPv4-mapped form, while its first and last match.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    net = ipaddress.ip_network(PREFIX)
    first, last = net.network_address, net.broadcast_address
    sibling = ipaddress.ip_address(int(first) + net.num_addresses + 5)
    neighbours = [first, first + 0xABCD, last]
    misses = [first - 1, last + 1, sibling, ipaddress.ip_address("::ffff:198.51.100.7")]
    for a in neighbours:
        assert a in net, f"setup: {a} must be inside {PREFIX}"
    for a in misses:
        assert a not in net, f"setup: {a} must be outside {PREFIX}"

    pattern = {"detail": {"peer": [{"cidr": PREFIX}]}}
    got_in = {str(a): _verdict(events, pattern, str(a)) for a in neighbours}
    assert all(got_in.values()), f"cidr {PREFIX} must match each address inside, got {got_in!r}"
    got_out = {a.exploded: _verdict(events, pattern, a.exploded) for a in misses}
    matched = sorted(a for a, r in got_out.items() if r)
    assert not matched, f"cidr {PREFIX} matched addresses outside it: {matched!r}"


def _verdict(events, pattern: dict, value: str) -> bool:
    """TestEventPattern's Result for an event whose detail carries `peer = value`."""
    event = {
        "id": "9c8b7a6f-5e4d-4c3b-a291-807f6e5d4c3b",
        "source": "example.vpn",
        "detail-type": "Tunnel Up",
        "account": "111122223333",
        "region": "us-west-2",
        "time": "2024-11-12T13:14:15Z",
        "resources": [],
        "detail": {"peer": value},
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""test-event-pattern-cidr-mask-past-address-width-rejected-beside-zero-and-one-bit-masks."""
from __future__ import annotations

import ipaddress
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-event-pattern-cidr-mask-past-address-width-rejected-beside-zero-and-one-bit-masks"
GROUP = "test-event-pattern"
SERVICES = ["events"]

_PREFIX = "Event pattern is not valid. Reason: "

# (mask, its sibling under one bit less, addresses spanning both halves of that shorter block)
_HALVES = [
    ("8000::/1", "::/1", ["8000::", "ffff:ffff::1", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                          "2001:db8::1"]),
    ("10.0.0.0/31", "10.0.0.2/31", ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"]),
    ("2001:db8::/127", "2001:db8::2/127", ["2001:db8::", "2001:db8::1", "2001:db8::2",
                                           "2001:db8::3"]),
]

# Each /0 mask with addresses it matches, one of them from the other family.
_ZERO = {
    "0.0.0.0/0": ["203.0.113.77", "0.0.0.0", "192.168.255.255", "2001:db8::9"],
    "::/0": ["2001:db8:ffff::1", "::", "192.0.2.10"],
}

# (masks at and past the address width, refusal reason, the longest accepted mask, an address
# it holds, the next address, which it does not)
_TOO_LONG = [
    (["10.0.0.0/32", "10.0.0.0/33"], "IPv4 mask bits must be < 32", "10.0.0.0/31", "10.0.0.1",
     "10.0.0.2"),
    (["2001:db8::/128", "2001:db8::/129"], "IPv6 mask bits must be < 128", "2001:db8::/127",
     "2001:db8::1", "2001:db8::2"),
]


def _envelope(ctx, address) -> str:
    return json.dumps({
        "id": "0d9a3c1e-5b7f-4e2a-9c60-2f4b8a1d7e35", "version": "0",
        "detail-type": "Peer Connected", "source": "example.network",
        "account": ctx.account, "time": "2024-03-09T12:00:00Z", "region": ctx.region,
        "resources": [], "detail": {"peer": address},
    })


def _pattern(operand) -> str:
    return json.dumps({"detail": {"peer": [{"cidr": operand}]}})


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cidr mask as long as the address width or longer is refused per family while the mask one
    bit shorter matches; two sibling masks partition their shorter block, and /0 spans both families.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")

    def matches(operand, address) -> bool:
        return ev.test_event_pattern(EventPattern=_pattern(operand),
                                     Event=_envelope(ctx, address))["Result"]

    not_partitioned, off_arithmetic = [], []
    for low, high, addresses in _HALVES:
        for address in addresses:
            got = (matches(low, address), matches(high, address))
            if got[0] is got[1]:
                not_partitioned.append((low, high, address, got))
            ip = ipaddress.ip_address(address)
            want = (ip in ipaddress.ip_network(low), ip in ipaddress.ip_network(high))
            if got != want:
                off_arithmetic.append((low, high, address, got, want))
    assert not not_partitioned, (
        f"(mask, sibling, address, verdicts) where the siblings do not split the block: "
        f"{not_partitioned!r}"
    )
    assert not off_arithmetic, (
        f"(mask, sibling, address, got, prefix arithmetic) verdicts: {off_arithmetic!r}"
    )

    unmatched = [(zero, address) for zero, addresses in _ZERO.items() for address in addresses
                 if not matches(zero, address)]
    assert not unmatched, f"(/0 mask, address) pairs that did not match: {unmatched!r}"

    for refused, reason, neighbour, inside, outside in _TOO_LONG:
        held = (matches(neighbour, inside), matches(neighbour, outside))
        assert held == (True, False), (
            f"cidr {neighbour!r} answered {held!r} for ({inside!r}, {outside!r}), "
            "expected (True, False)"
        )
        expected = ("InvalidEventPatternException", _PREFIX + reason)
        for operand in refused:
            got = _refusal(lambda o=operand, a=inside: ev.test_event_pattern(
                EventPattern=_pattern(o), Event=_envelope(ctx, a)))
            assert got == expected, f"cidr {operand!r} answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

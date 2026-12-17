"""test-event-pattern-cidr-misses-decorated-spellings-of-an-inside-host."""

from __future__ import annotations

import ipaddress
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-event-pattern-cidr-misses-decorated-spellings-of-an-inside-host"
GROUP = "test-event-pattern"
SERVICES = ["events"]

BLOCK = "198.51.100.0/24"
HOST = "198.51.100.23"
PAIR = "203.0.113.8/31"


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A `cidr` operand misses an inside host written with a port, a prefix length, padding or
    a truncated form; a /32 operand is refused while a /31 holds just its two hosts.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    assert ipaddress.ip_address(HOST) in ipaddress.ip_network(BLOCK), f"setup: {HOST} not in {BLOCK}"
    block = {"detail": {"client": [{"cidr": BLOCK}]}}

    # Legal neighbour: the plain dotted-quad spelling of the same host matches.
    control = _judge(events, ctx.region, block, HOST)
    assert control is True, f"cidr {BLOCK} gave {control!r} for the plain host {HOST}"

    decorated = {
        "with-port": f"{HOST}:443",
        "with-prefix-length": f"{HOST}/32",
        "leading-space": f" {HOST}",
        "trailing-space": f"{HOST} ",
        "three-octets": "198.51.100",
        "bracketed": f"[{HOST}]",
    }
    got = {name: _judge(events, ctx.region, block, value) for name, value in decorated.items()}
    matched = sorted(name for name, result in got.items() if result)
    assert not matched, f"cidr {BLOCK} matched decorated spellings {matched!r}; verdicts {got!r}"

    # A /32 operand is refused; its legal neighbour /31 is accepted and holds exactly two hosts.
    refused = {"detail": {"client": [{"cidr": "203.0.113.9/32"}]}}
    got_refusal = _refusal(lambda: _judge(events, ctx.region, refused, "203.0.113.9"))
    want_refusal = (
        "InvalidEventPatternException",
        "Event pattern is not valid. Reason: IPv4 mask bits must be < 32",
    )
    assert got_refusal == want_refusal, f"a /32 operand gave {got_refusal!r}, want {want_refusal!r}"
    pair = ipaddress.ip_network(PAIR)
    first = pair.network_address
    probes = (first - 1, first, first + 1, first + 2)
    host_pair = {"detail": {"client": [{"cidr": PAIR}]}}
    got_pair = {str(a): _judge(events, ctx.region, host_pair, str(a)) for a in probes}
    want_pair = {str(a): a in pair for a in probes}
    assert got_pair == want_pair, f"cidr {PAIR} verdicts {got_pair!r}, expected {want_pair!r}"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError `call` raises; a success raises with what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the pattern to be refused, but TestEventPattern gave {result!r}")

def _judge(events, region: str, pattern: dict, value: str) -> bool:
    """Result of TestEventPattern for an event whose detail.client is `value`."""
    event = {
        "id": "c4d5e6f7-a8b9-4c0d-9e1f-2a3b4c5d6e7f",
        "source": "example.gateway",
        "detail-type": "Session Opened",
        "account": "111122223333",
        "region": region,
        "time": "2025-04-05T06:07:08Z",
        "resources": [],
        "detail": {"client": value},
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

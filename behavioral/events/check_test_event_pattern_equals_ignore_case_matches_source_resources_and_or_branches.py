"""test-event-pattern-equals-ignore-case-matches-source-resources-and-or-branches."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "test-event-pattern-equals-ignore-case-matches-source-resources-and-or-branches"
GROUP = "test-event-pattern"
SERVICES = ["events"]

ARCHIVE_ARN = "arn:aws:s3:::example-ledger-archive/Quarter-Four"


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`equals-ignore-case` matches a differently cased `source`, one element of `resources`,
    either operand of a two-operand list, a deep detail leaf and one `$or` branch.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")

    def judge(pattern: dict, **fields) -> bool:
        return _judge(events, ctx.region, pattern, **fields)

    by_source = {"source": [{"equals-ignore-case": "EXAMPLE.Ledger"}]}
    got = judge(by_source, source="example.ledger")
    assert got is True, f"equals-ignore-case on source gave {got!r} for 'example.ledger'"
    # Legal neighbour: the plain string operand on the same field holds to the exact casing.
    exact = {"source": ["EXAMPLE.Ledger"]}
    got_exact = judge(exact, source="example.ledger")
    assert got_exact is False, (
        f"the exact operand 'EXAMPLE.Ledger' gave {got_exact!r} for 'example.ledger'"
    )

    by_resource = {"resources": [{"equals-ignore-case": ARCHIVE_ARN.upper()}]}
    got = judge(by_resource, resources=["arn:aws:s3:::example-other", ARCHIVE_ARN])
    assert got is True, f"equals-ignore-case on one resources element gave {got!r}"

    two = {"detail": {"stage": [{"equals-ignore-case": "draft"},
                                {"equals-ignore-case": "Posted"}]}}
    got_two = {v: judge(two, detail={"stage": v}) for v in ("DRAFT", "posted", "voided")}
    want_two = {"DRAFT": True, "posted": True, "voided": False}
    assert got_two == want_two, f"two equals-ignore-case operands gave {got_two!r}, want {want_two!r}"

    deep = {"detail": {"entry": {"meta": {"currency": [{"equals-ignore-case": "eur"}]}}}}
    got = judge(deep, detail={"entry": {"meta": {"currency": "EuR"}}})
    assert got is True, f"equals-ignore-case on a nested leaf gave {got!r} for 'EuR'"

    either = {"detail": {"$or": [{"region-code": [{"equals-ignore-case": "north"}]},
                                 {"desk": [{"equals-ignore-case": "Treasury"}]}]}}
    got_or = {
        "second": judge(either, detail={"region-code": "south", "desk": "TREASURY"}),
        "first": judge(either, detail={"region-code": "North", "desk": "audit"}),
        "neither": judge(either, detail={"region-code": "south", "desk": "audit"}),
    }
    want_or = {"second": True, "first": True, "neither": False}
    assert got_or == want_or, f"$or of equals-ignore-case gave {got_or!r}, want {want_or!r}"


def _judge(events, region: str, pattern: dict, *, source: str = "example.ledger",
           resources: list | None = None, detail: dict | None = None) -> bool:
    """Result of TestEventPattern for one envelope built from the given fields."""
    event = {
        "id": "3f1e2d4c-5b6a-4978-8a9b-c0d1e2f3a4b5",
        "source": source,
        "detail-type": "Ledger Entry",
        "account": "111122223333",
        "region": region,
        "time": "2025-02-03T04:05:06Z",
        "resources": resources if resources is not None else [],
        "detail": detail if detail is not None else {},
    }
    out = events.test_event_pattern(EventPattern=json.dumps(pattern), Event=json.dumps(event))
    assert type(out.get("Result")) is bool, f"Result is not a boolean: {out.get('Result')!r}"
    return out["Result"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

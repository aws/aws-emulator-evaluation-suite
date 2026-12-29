"""filter-log-events-unmask-true-restores-masked-events-across-streams."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-unmask-true-restores-masked-events-across-streams"
GROUP = "data-protection"
SERVICES = ["logs"]

_EMAIL_ID = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"
_MASK_RUN = re.compile(r"\*+")
_EVENT_ID = re.compile(r"\d{40,}")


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


def _policy(name: str) -> str:
    return json.dumps(
        {
            "Name": name,
            "Version": "2021-06-01",
            "Statement": [
                {
                    "Sid": "find-addresses",
                    "DataIdentifier": [_EMAIL_ID],
                    "Operation": {"Audit": {"FindingsDestination": {}}},
                },
                {
                    "Sid": "hide-addresses",
                    "DataIdentifier": [_EMAIL_ID],
                    "Operation": {"Deidentify": {"MaskConfig": {}}},
                },
            ],
        }
    )


def _filter_all(logs, group: str, pattern: str, **extra) -> list[dict]:
    """Every event FilterLogEvents returns for ``pattern``, following nextToken to the end."""
    events: list[dict] = []
    kwargs = {"logGroupName": group, "filterPattern": pattern, **extra}
    while True:
        page = logs.filter_log_events(**kwargs)
        events.extend(page["events"])
        token = page.get("nextToken")
        if not token:
            return events
        kwargs["nextToken"] = token


def _masked_form(original: str, masked: str, address: str) -> bool:
    """True when ``masked`` is ``original`` with ``address`` replaced by a run of asterisks."""
    head, _, tail = original.partition(address)
    if not (masked.startswith(head) and masked.endswith(tail)):
        return False
    middle = masked[len(head):len(masked) - len(tail)]
    return bool(_MASK_RUN.fullmatch(middle))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """FilterLogEvents masks an email address a log group's data protection policy names, and
    unmask=true returns every matching event from every stream with its original text.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/mask-sensitive-log-data.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-fleunmask-")
    stream_a = "orders-a"
    stream_b = "orders-b"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    for stream in (stream_a, stream_b):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)

    logs.put_data_protection_policy(
        logGroupIdentifier=group, policyDocument=_policy(ctx.unique_name("sim2real-dpp-"))
    )
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_data_protection_policy(logGroupIdentifier=group),
            "ResourceNotFoundException",
        )
    )

    # A new policy reaches the ingest path a while after PutDataProtectionPolicy returns: write a
    # fresh canary until one is stored masked, so every later event is ingested under the policy.
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 600.0) - 120.0))
    attempt = 0
    while True:
        attempt += 1
        canary = f"canary-{attempt:03d}"
        address = f"probe{attempt}@example.org"
        logs.put_log_events(
            logGroupName=group,
            logStreamName=stream_a,
            logEvents=[{"timestamp": int(time.time() * 1000), "message": f"{canary} {address}"}],
        )
        settle = time.monotonic() + 20.0
        while True:
            seen = [e["message"] for e in _filter_all(logs, group, f'"{canary}"')]
            if seen or time.monotonic() >= settle:
                break
            time.sleep(2.0)
        if seen and address not in seen[0]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no canary was stored masked before the deadline; last read {seen!r}"
            )
        time.sleep(2.0)

    run_id = "batch7"
    addr_a = "first.buyer@example.org"
    addr_b = "second.buyer@example.org"
    originals = {
        stream_a: f"{run_id} order=101 contact={addr_a} status=paid",
        stream_b: f"{run_id} order=102 contact={addr_b} status=open",
    }
    plain = f"{run_id} order=103 contact=none status=void"
    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream_a,
        logEvents=[{"timestamp": now, "message": originals[stream_a]}],
    )
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream_b,
        logEvents=[
            {"timestamp": now, "message": originals[stream_b]},
            {"timestamp": now + 1, "message": plain},
        ],
    )

    expected_count = 3
    poll_end = time.monotonic() + 90.0
    default_read: list[dict] = []
    while time.monotonic() < poll_end:
        default_read = _filter_all(logs, group, run_id)
        if len(default_read) >= expected_count:
            break
        time.sleep(2.0)
    assert len(default_read) == expected_count, (
        f"FilterLogEvents for {run_id!r} returned {len(default_read)} events, expected "
        f"{expected_count}: {[e['message'] for e in default_read]!r}"
    )

    unmasked_read = _filter_all(logs, group, run_id, unmask=True)
    explicit_masked = _filter_all(logs, group, run_id, unmask=False)

    for label, read in (("default", default_read), ("unmask=true", unmasked_read),
                        ("unmask=false", explicit_masked)):
        bad = [e.get("eventId") for e in read if not _EVENT_ID.fullmatch(str(e.get("eventId", "")))]
        assert not bad, f"the {label} read returned event ids not in the numeric form: {bad!r}"
    by_id_default = {e["eventId"]: e for e in default_read}
    by_id_unmasked = {e["eventId"]: e for e in unmasked_read}
    by_id_explicit = {e["eventId"]: e for e in explicit_masked}
    assert len(by_id_default) == expected_count, (
        f"the default read's {expected_count} events carry {len(by_id_default)} distinct ids"
    )
    assert set(by_id_unmasked) == set(by_id_default) == set(by_id_explicit), (
        "unmask must change only the text of the same events; event ids were "
        f"default={len(by_id_default)} unmasked={len(by_id_unmasked)} "
        f"explicit-false={len(by_id_explicit)} and differ between the reads"
    )

    restored = {e["logStreamName"]: [] for e in unmasked_read}
    for e in unmasked_read:
        restored[e["logStreamName"]].append(e["message"])
    assert restored == {stream_a: [originals[stream_a]], stream_b: [originals[stream_b], plain]}, (
        f"unmask=true must return each stream's events as ingested; got {restored!r}"
    )

    for event_id, masked in by_id_default.items():
        original = by_id_unmasked[event_id]["message"]
        assert by_id_explicit[event_id]["message"] == masked["message"], (
            f"unmask=false returned {by_id_explicit[event_id]['message']!r} where the default "
            f"read returned {masked['message']!r}"
        )
        if original == plain:
            assert masked["message"] == plain, (
                f"an event with no email address was altered on read: {masked['message']!r}"
            )
            continue
        address = addr_a if addr_a in original else addr_b
        assert _masked_form(original, masked["message"], address), (
            f"the default read of {original!r} should replace {address!r} with asterisks and "
            f"keep the rest; got {masked['message']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

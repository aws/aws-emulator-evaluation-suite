"""live-tail-stream-prefix-list-caps-at-one-hundred."""
from __future__ import annotations

import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "live-tail-stream-prefix-list-caps-at-one-hundred"
GROUP = "live-tail"
SERVICES = ["logs"]

_PREFIX_LIMIT = 100


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    close = getattr(result.get("responseStream"), "close", None)
    if close:
        close()
    raise AssertionError(f"expected the session to be refused, but it opened: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Live Tail session takes up to 100 stream-name prefixes and delivers events from a stream
    matching only the 100th, never from an unmatched stream; a 101-entry list is refused.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lt-prefixes-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )

    prefixes = [f"pfx{i:03d}-" for i in range(_PREFIX_LIMIT)]
    matched_stream = f"{prefixes[-1]}tail"
    unmatched_stream = "unlisted-tail"
    for stream in (matched_stream, unmatched_stream):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)

    arns = [
        g["logGroupArn"]
        for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ]
    assert len(arns) == 1, f"expected one log group named after the check, got {len(arns)} ARNs"
    group_arn = arns[0]

    session = logs.start_live_tail(logGroupIdentifiers=[group_arn], logStreamNamePrefixes=prefixes)
    stream = session["responseStream"]
    ctx.on_cleanup(stream.close)

    started: list[dict] = []
    delivered: list[tuple[str, str]] = []
    ready = threading.Event()

    def _consume() -> None:
        try:
            for event in stream:
                if "sessionStart" in event:
                    started.append(event["sessionStart"])
                    ready.set()
                for result in event.get("sessionUpdate", {}).get("sessionResults", []):
                    delivered.append((result.get("logStreamName", ""), result.get("message", "")))
        except Exception:  # noqa: BLE001 - closing the session ends the iterator with an error
            return

    threading.Thread(target=_consume, daemon=True).start()
    try:
        assert ready.wait(timeout=max(5.0, min(60.0, _time_left(ctx) - 90))), (
            "StartLiveTail with 100 stream-name prefixes never sent its sessionStart event"
        )
        echoed = started[0].get("logStreamNamePrefixes")
        assert echoed == prefixes, (
            f"sessionStart listed {len(echoed or [])} prefixes, expected the 100 requested "
            f"in order; first and last were {(echoed or [None])[0]!r}, {(echoed or [None])[-1]!r}"
        )

        marker = ctx.unique_name("ltmark")
        deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 60))
        seen: list[str] = []
        attempt = 0
        first_put = time.monotonic()
        while not seen and attempt < 15 and time.monotonic() < deadline:
            attempt += 1
            now = int(time.time() * 1000)
            # The unmatched stream is written first, so its event is never later than the matched one.
            for name in (unmatched_stream, matched_stream):
                logs.put_log_events(
                    logGroupName=group,
                    logStreamName=name,
                    logEvents=[{"timestamp": now, "message": f"{marker} {name} {attempt}"}],
                )
            wait_until = min(deadline, time.monotonic() + 6)
            while not seen and time.monotonic() < wait_until:
                seen = [m for s, m in list(delivered) if s == matched_stream and marker in m]
                time.sleep(0.5)

        assert seen, (
            f"no event from the stream matching the 100th prefix arrived in {attempt} attempts; "
            f"the session delivered {list(delivered)!r}"
        )

        # With the session still open, hold for three times the matched event's latency
        # (at least 10 s, at most 60 s) so a late delivery from the unmatched stream is caught.
        latency = time.monotonic() - first_put
        hold_until = time.monotonic() + min(60.0, max(10.0, 3 * latency))
        stray = [m for s, m in list(delivered) if s == unmatched_stream]
        while not stray and time.monotonic() < hold_until:
            time.sleep(1.0)
            stray = [m for s, m in list(delivered) if s == unmatched_stream]
        assert stray == [], f"events from a stream matching no prefix were delivered: {stray!r}"
    finally:
        stream.close()

    over = prefixes + ["pfx100-"]
    got = _refusal(
        lambda: logs.start_live_tail(logGroupIdentifiers=[group_arn], logStreamNamePrefixes=over)
    )
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '[{', '.join(over)}]' at 'logStreamNamePrefixes' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_PREFIX_LIMIT}",
    )
    assert got == expected, (
        f"a 101-entry logStreamNamePrefixes list gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

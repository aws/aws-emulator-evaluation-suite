"""start-live-tail-stream-name-prefix-over-512-characters-rejected."""
from __future__ import annotations

import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-live-tail-stream-name-prefix-over-512-characters-rejected"
GROUP = "live-tail"
SERVICES = ["logs"]

_PREFIX_MAX = 512


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    stream = result.get("responseStream") if isinstance(result, dict) else None
    if stream is not None:
        stream.close()
    raise AssertionError("expected StartLiveTail to be refused, but it opened a session")


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by the check's remaining budget, kept above a floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


class _Session:
    """Reads one live tail response stream on a background thread."""

    def __init__(self, stream) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self.start: dict | None = None
        self.lines: list[dict] = []
        self.error: BaseException | None = None
        self._opened = threading.Event()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        try:
            for event in self._stream:
                if "sessionStart" in event:
                    self.start = event["sessionStart"]
                    self._opened.set()
                elif "sessionUpdate" in event:
                    with self._lock:
                        self.lines.extend(event["sessionUpdate"].get("sessionResults", []))
        except Exception as exc:  # recorded and asserted on by the check, never swallowed
            self.error = exc
        finally:
            self._opened.set()

    def opened(self, wait_s: float) -> dict:
        self._opened.wait(wait_s)
        assert self.error is None, f"the live tail stream failed: {self.error!r}"
        assert self.start is not None, f"no sessionStart event within {wait_s:.0f}s"
        return self.start

    def seen(self) -> list[dict]:
        with self._lock:
            return list(self.lines)

    def close(self) -> None:
        self._stream.close()
        self._reader.join(10.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartLiveTail refuses a 513-character logStreamNamePrefixes entry; a 512-character prefix
    opens a session that echoes it and pushes a line written to a stream of exactly that name.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-ltpfx-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    found = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
             if g["logGroupName"] == group]
    assert len(found) == 1, f"expected one log group named {group!r}, got {len(found)}"
    group_arn = found[0]["logGroupArn"]

    stem = ctx.unique_name("tail-")
    at_limit = stem + "p" * (_PREFIX_MAX - len(stem))
    over_limit = at_limit + "p"

    code, message = _refusal(lambda: logs.start_live_tail(logGroupIdentifiers=[group_arn],
                                                          logStreamNamePrefixes=[over_limit]))
    assert code == "InvalidParameterException", (
        f"a {len(over_limit)}-character prefix was refused with code {code!r}"
    )
    # The message echoes the refused value; only the text around it is graded.
    head = "1 validation error detected: Value '["
    tail = (
        "]' at 'logStreamNamePrefixes' failed to satisfy constraint: Member must satisfy "
        "constraint: [Member must have length less than or equal to 512, Member must have "
        "length greater than or equal to 1, Member must satisfy regular expression pattern: "
        "[^:*]*]"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"a {len(over_limit)}-character prefix was refused with message {message!r}"
    )

    resp = logs.start_live_tail(logGroupIdentifiers=[group_arn],
                                logStreamNamePrefixes=[at_limit])
    session = _Session(resp["responseStream"])
    ctx.on_cleanup(session.close)
    start = session.opened(_wait_s(ctx, 60.0))
    assert start.get("logStreamNamePrefixes") == [at_limit], (
        f"sessionStart echoed prefixes of lengths "
        f"{[len(p) for p in start.get('logStreamNamePrefixes') or []]!r}, expected [512]"
    )
    assert start.get("logGroupIdentifiers") == [group_arn], (
        f"sessionStart echoed log groups {start.get('logGroupIdentifiers')!r}"
    )

    # The stream name equals the prefix, so its lines are inside the session's scope.
    logs.create_log_stream(logGroupName=group, logStreamName=at_limit)
    marker = ctx.unique_name("line-")
    written: set[str] = set()
    def pushed() -> bool:
        return any(r.get("message") in written for r in session.seen())

    # A session that reported sessionStart may not deliver yet, so a fresh line goes out each
    # round until one arrives.
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    for n in range(25):
        if pushed() or time.monotonic() > deadline:
            break
        line = f"{marker} {n}"
        put = logs.put_log_events(logGroupName=group, logStreamName=at_limit,
                                  logEvents=[{"timestamp": int(time.time() * 1000),
                                              "message": line}])
        assert not put.get("rejectedLogEventsInfo"), f"line refused: {put!r}"
        written.add(line)
        settle = time.monotonic() + 4.0
        while not pushed() and time.monotonic() < settle:
            time.sleep(1.0)
    assert session.error is None, f"the live tail stream failed: {session.error!r}"
    ours = [r for r in session.seen() if r.get("message") in written]
    assert ours, f"none of {len(written)} lines written to the tailed stream was pushed"
    names = {r.get("logStreamName") for r in ours}
    assert names == {at_limit}, (
        f"pushed lines named streams of lengths {sorted(len(n or '') for n in names)!r}, "
        f"expected only the 512-character stream"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""filter-log-events-token-from-another-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-token-from-another-group-rejected"
GROUP = "pagination"
SERVICES = ["logs"]

_INVALID_TOKEN = ("InvalidParameterException", "The specified nextToken is invalid.")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _seed(logs, group: str, words: list[str], first_ms: int) -> None:
    """A tagged log group holding one stream with ``words`` as events one millisecond apart."""
    logs.create_log_stream(logGroupName=group, logStreamName="feed")
    put = logs.put_log_events(
        logGroupName=group, logStreamName="feed",
        logEvents=[{"timestamp": first_ms + i, "message": w} for i, w in enumerate(words)],
    )
    assert "rejectedLogEventsInfo" not in put, (
        f"events for {group} were rejected: {put['rejectedLogEventsInfo']!r}"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """FilterLogEvents refuses a nextToken it issued for one log group when sent for another group,
    while that token still resumes its own group and the other group pages with its own tokens.
    """
    logs = ctx.client("logs")
    first_ms = int(time.time() * 1000) - 10000
    group_a = ctx.unique_name("sim2real-behav-fle-xgrp-a-")
    group_b = ctx.unique_name("sim2real-behav-fle-xgrp-b-")
    words_a = [f"alpha-{i}" for i in range(4)]
    words_b = [f"bravo-{i}" for i in range(4)]
    for group, words in ((group_a, words_a), (group_b, words_b)):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(
            lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"
        ))
        _seed(logs, group, words, first_ms)

    def page(group, token=None):
        args = {"logGroupName": group, "startTime": first_ms, "limit": 2}
        if token is not None:
            args["nextToken"] = token
        return logs.filter_log_events(**args)

    def follow(group, token):
        """Every message reached by following nextToken from ``token``, empty pages included."""
        seen, nxt = [], token
        for _ in range(10):
            if not nxt:
                break
            more = page(group, nxt)
            seen.extend(e["message"] for e in more["events"])
            nxt = more.get("nextToken")
        return seen

    def walk(group):
        """(first page's messages, its nextToken, every message reached from the start)."""
        head = page(group)
        first = [e["message"] for e in head["events"]]
        token = head.get("nextToken")
        return first, token, first + follow(group, token)

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        head_a, token_a, seen_a = walk(group_a)
        _, _, seen_b = walk(group_b)
        if (token_a and len(seen_a) == len(set(seen_a)) and sorted(seen_a) == words_a
                and sorted(seen_b) == words_b):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"paging did not reach every event: {group_a} gave {seen_a!r} "
                f"(token present {bool(token_a)}), {group_b} gave {seen_b!r}"
            )
        time.sleep(2)
    assert isinstance(token_a, str) and token_a, f"first page token is {token_a!r}"
    assert len(head_a) <= 2, f"the first page of {group_a} held {head_a!r}, limit 2"

    resumed = follow(group_a, token_a)
    assert resumed and not set(resumed) & set(head_a), (
        f"the token resumed {group_a} with {resumed!r}, overlapping its first page {head_a!r}"
    )
    assert head_a + resumed == seen_a, (
        f"first page {head_a!r} plus the resumed pages {resumed!r} differ from the walk {seen_a!r}"
    )

    got = _refused(lambda: page(group_b, token_a))
    assert got == _INVALID_TOKEN, (
        f"a token issued for another log group was answered {got!r}, expected {_INVALID_TOKEN!r}"
    )

    again = follow(group_a, token_a)
    assert again == resumed, (
        f"after the refusal the token resumed {group_a} with {again!r}, before with {resumed!r}"
    )
    _, _, after_b = walk(group_b)
    assert sorted(after_b) == words_b and len(after_b) == len(set(after_b)), (
        f"{group_b} paged with its own tokens returned {after_b!r}, expected {words_b!r} once each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

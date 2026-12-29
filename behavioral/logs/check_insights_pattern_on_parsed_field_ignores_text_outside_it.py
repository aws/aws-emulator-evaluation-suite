"""insights-pattern-on-parsed-field-ignores-text-outside-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pattern-on-parsed-field-ignores-text-outside-it"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_TERMINAL = frozenset({"Complete", "Failed", "Cancelled", "Timeout", "Unknown"})

# Two shapes after the "Failed to do: " marker, each behind prefixes of differing structure.
_CONNECT = [
    ("worker-17 retrying", "db-3", "120"),
    ("scheduler tick 99 phase two", "db-8", "75"),
    ("worker-4 retrying", "db-1", "9"),
    ("edge proxy restarted twice", "db-6", "300"),
]
_CONFIG = [
    ("gateway-2 boot", "7"),
    ("a cron job named nightly", "12"),
    ("gateway-9 boot", "3"),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _finished_rows(logs, ctx, group: str, bounds: tuple[int, int], text: str) -> list[dict]:
    """The rows of ``text`` over ``group`` once the query completes."""
    qid = logs.start_query(
        logGroupName=group, startTime=bounds[0], endTime=bounds[1], queryString=text
    )["queryId"]
    assert isinstance(qid, str) and re.fullmatch(r"[!-~]{1,256}", qid), (
        f"StartQuery gave query id of shape {type(qid).__name__} length {len(str(qid))}"
    )
    limit = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] in _TERMINAL:
            break
        assert time.monotonic() < limit, f"{text!r} still {page['status']!r} at its limit"
        time.sleep(1)
    assert page["status"] == "Complete", f"{text!r} ended in status {page['status']!r}"
    return [{c["field"]: c["value"] for c in row} for row in page["results"]]


def _words(text: str) -> set[str]:
    """The alphanumeric words of ``text``."""
    return set(re.findall(r"[A-Za-z0-9]+", text))


def _dynamic_values(row: dict) -> set[str]:
    """Every value the row's dynamic tokens enumerate."""
    found: set[str] = set()
    for token in json.loads(row["@tokens"]):
        if token.get("isDynamic"):
            found |= set(token.get("enumerations", {}))
    return found


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """pattern over a field extracted by parse clusters only that field's text, so events whose
    prefixes differ fold into one row per extracted shape, while pattern @message splits them.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Pattern.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-pattern-parsed-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    stream = "app"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    lines = [f"{pre} Failed to do: connect to {db} after {ms} ms" for pre, db, ms in _CONNECT]
    lines += [f"{pre} Failed to do: load config version {v}" for pre, v in _CONFIG]
    lines.append("heartbeat ok")
    first = (int(time.time()) - 600) * 1000
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": first + i * 1000, "message": line} for i, line in enumerate(lines)
    ])
    bounds = (first // 1000 - 60, int(time.time()) + 60)

    limit = time.monotonic() + max(10.0, min(180.0, (ctx.time_left() or 300.0) - 90.0))
    while True:
        n = _finished_rows(logs, ctx, group, bounds, "stats count(*) as n")
        if n and n[0].get("n") == str(len(lines)):
            break
        assert time.monotonic() < limit, f"{n!r} of {len(lines)} events were queryable in time"
        time.sleep(2)

    failing = len(_CONNECT) + len(_CONFIG)
    parsed = _finished_rows(
        logs, ctx, group, bounds,
        "filter @message like /Failed to do/ | parse @message 'Failed to do: *' as cause"
        " | pattern cause | sort @sampleCount desc",
    )
    parsed_total = sum(int(r["@sampleCount"]) for r in parsed)
    assert parsed_total == failing, f"pattern cause counted {parsed_total} events, not {failing}"
    seen: set[str] = set()
    for row in parsed:
        seen |= _dynamic_values(row)
    want = {db for _, db, _ in _CONNECT} | {ms for _, _, ms in _CONNECT} | {v for _, v in _CONFIG}
    assert want <= seen, (
        f"pattern cause enumerated {sorted(seen)!r}; missing extracted values {sorted(want - seen)!r}"
    )
    extracted = [line.split("Failed to do: ", 1)[1] for line in lines if "Failed to do: " in line]
    prefix_only = _words(" ".join(p for p, *_ in _CONNECT + _CONFIG)) - _words(" ".join(extracted))
    for row in parsed:
        leaked = (_words(row["@pattern"]) | _words(" ".join(_dynamic_values(row)))) & prefix_only
        assert not leaked, (
            f"pattern cause row {row['@pattern']!r} holds prefix text {sorted(leaked)!r}"
            " from outside the parsed field"
        )

    whole = _finished_rows(logs, ctx, group, bounds,
                           "filter @message like /Failed to do/ | pattern @message")
    whole_total = sum(int(r["@sampleCount"]) for r in whole)
    assert whole_total == failing, f"pattern @message counted {whole_total} events, not {failing}"
    assert len(whole) > len(parsed), (
        f"pattern @message gave {len(whole)} row(s), expected the differing prefixes to split"
        f" the events into more than the {len(parsed)} rows of pattern cause"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

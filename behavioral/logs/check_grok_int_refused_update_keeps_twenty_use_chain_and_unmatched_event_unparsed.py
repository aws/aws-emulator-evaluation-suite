"""grok-int-refused-update-keeps-twenty-use-chain-and-unmatched-event-unparsed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-int-refused-update-keeps-twenty-use-chain-and-unmatched-event-unparsed"
GROUP = "transformer"
SERVICES = ["logs"]

CAP = 20
FIELDS = [f"n{i:02d}" for i in range(1, CAP + 2)]
READINGS = ["-3", "+14", "0", "0099", "-0", "250", "+8", "-71", "6", "1000",
            "-12", "+0", "33", "-0005", "47", "+512", "2", "-900", "77", "+31", "-6"]
MATCHED = ";".join(READINGS[:CAP])
UNMATCHED = "sensor offline: no readings in this interval"


def _chain(uses: int) -> list[dict]:
    """One grok processor holding ``uses`` INT captures joined by semicolons."""
    return [{"grok": {"match": ";".join(f"%{{INT:{f}}}" for f in FIELDS[:uses])}}]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` raises; an acceptance fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rows_by_message(ctx, logs, group: str, since_s: int, want: set[str]) -> dict[str, dict]:
    """Insights rows of ``group`` keyed by @message, once every message in ``want`` is indexed.

    Each row carries @ptr and every capture name, the one past the cap included."""
    columns = ", ".join(["@message", "@ptr"] + FIELDS)
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 300.0) - 60.0))
    pause = 2.0
    rows: dict[str, dict] = {}
    while True:
        qid = logs.start_query(logGroupName=group, startTime=since_s,
                               endTime=int(time.time()) + 60,
                               queryString=f"fields {columns} | limit 10")["queryId"]
        res = logs.get_query_results(queryId=qid)
        while res["status"] in ("Scheduled", "Running"):
            if time.monotonic() > deadline:
                raise AssertionError(f"the Insights query was still {res['status']!r} at the deadline")
            time.sleep(2)
            res = logs.get_query_results(queryId=qid)
        assert res["status"] == "Complete", f"the Insights query ended {res['status']!r}"
        rows = {}
        for result in res["results"]:
            cells = {c["field"]: c["value"] for c in result}
            rows[cells.get("@message", "")] = cells
        if want <= set(rows):
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"Insights never returned both ingested events; rows {rows!r}")
        # Freshly ingested events become queryable in Insights after an indexing delay.
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _record(logs, row: dict) -> dict:
    """The stored record GetLogRecord returns for the event an Insights row points at."""
    return logs.get_log_record(logRecordPointer=row["@ptr"])["logRecord"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A grok transformer using INT twenty times survives a refused twenty-one-use update and
    keeps parsing ingested events, each signed or zero-padded integer kept as written; an
    ingested line it does not match keeps its raw message and gains none of the capture fields.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-grok-int-")
    stream = "readings"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_chain(CAP))
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_transformer(logGroupIdentifier=g),
                             "ResourceNotFoundException"))
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == _chain(CAP), f"the twenty-use chain was stored as {stored!r}"

    seen = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                 transformerConfig=_chain(CAP + 1)))
    want = ("InvalidParameterException", f"Grok parser supports a maximum of {CAP} patterns")
    assert seen == want, f"a twenty-one-use update answered {seen!r}, expected {want!r}"
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == _chain(CAP), f"after the refused update the transformer reads {stored!r}"

    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    ctx.on_cleanup(_teardown(
        lambda g=group: logs.delete_log_stream(logGroupName=g, logStreamName=stream),
        "ResourceNotFoundException"))
    since_s = int(time.time()) - 300
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": now_ms, "message": MATCHED},
        {"timestamp": now_ms + 1, "message": UNMATCHED},
    ])

    rows = _rows_by_message(ctx, logs, group, since_s, {MATCHED, UNMATCHED})
    expected = dict(zip(FIELDS[:CAP], READINGS[:CAP]))
    parsed = {f: v for f, v in rows[MATCHED].items() if f in FIELDS}
    assert parsed == expected, (
        f"the matching event was stored with {parsed!r}, expected {expected!r}")
    leaked = {f: v for f, v in rows[UNMATCHED].items() if f not in ("@message", "@ptr")}
    assert leaked == {}, f"the line the pattern does not match was stored with fields {leaked!r}"
    for message in (MATCHED, UNMATCHED):
        raw = _record(logs, rows[message]).get("@message")
        assert raw == message, f"the stored record reads {raw!r}, expected {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

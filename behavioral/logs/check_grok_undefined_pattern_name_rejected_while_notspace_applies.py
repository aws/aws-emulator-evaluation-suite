"""grok-undefined-pattern-name-rejected-while-notspace-applies."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-undefined-pattern-name-rejected-while-notspace-applies"
GROUP = "transformers"
SERVICES = ["logs"]

# A pattern name no grok library defines, one character away from the real NOTSPACE.
_UNDEFINED = "NOT_SPACE"
_MESSAGES = {
    "hello_world123": {"token": "hello_world123"},
    "a-b.c/d:e": {"token": "a-b.c/d:e"},
}
# GetLogRecord returns these paging tokens beside the event's own fields.
_RECORD_TOKENS = {"backwardToken", "forwardToken"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_for(read, done, *, what: str, budget_s: float, every_s: float):
    """Call ``read`` until ``done`` holds for its result; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(every_s)


def _ingested_fields(logs, group: str, since_s: int) -> dict:
    """The fields the transformer added to each stored event of ``group``, keyed by raw message."""
    qid = logs.start_query(
        logGroupName=group,
        startTime=since_s,
        endTime=int(time.time()) + 300,
        queryString="fields @ptr | limit 50",
    )["queryId"]
    answer = _wait_for(
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] not in ("Scheduled", "Running"),
        what="the Logs Insights query finishing",
        budget_s=60,
        every_s=2,
    )
    assert answer["status"] == "Complete", f"the Insights query ended {answer['status']!r}"
    found = {}
    for row in answer["results"]:
        ptr = next(f["value"] for f in row if f["field"] == "@ptr")
        record = logs.get_log_record(logRecordPointer=ptr)["logRecord"]
        found[record["@message"]] = {
            k: v for k, v in record.items() if not k.startswith("@") and k not in _RECORD_TOKENS
        }
    return found


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:control", "plane:data",
)
def run(ctx) -> None:
    """PutTransformer refuses a grok pattern naming an undefined pattern and stores nothing, while
    the defined NOTSPACE pattern is accepted and captures each whole non-whitespace event on ingest.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-notspace-")
    bad = [{"grok": {"match": f"%{{{_UNDEFINED}:token}}"}}]
    good = [{"grok": {"match": "%{NOTSPACE:token}"}}]

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    before = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert not before, f"a new log group already reports a transformer: {before!r}"

    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=bad))
    want = ("InvalidParameterException", f"No definition for key '{_UNDEFINED}' found")
    assert got == want, f"PutTransformer with an undefined grok pattern answered {got!r}, expected {want!r}"

    after = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert after == before, (
        f"after the refusal GetTransformer reports {after!r}, expected the untouched {before!r}"
    )

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=good)
    stored = _wait_for(
        lambda: logs.get_transformer(logGroupIdentifier=group).get("transformerConfig"),
        lambda cfg: cfg == good,
        what="GetTransformer returning the NOTSPACE processor",
        budget_s=60,
        every_s=2,
    )
    assert stored == good, f"stored transformer {stored!r}, expected {good!r}"

    logs.create_log_stream(logGroupName=group, logStreamName="tokens")
    since_s = int(time.time()) - 60
    now_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="tokens",
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(_MESSAGES)],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    # Insights indexing and the transformed view of a record both lag ingestion: poll until every
    # event is queryable with transformed fields.
    fields = _wait_for(
        lambda: _ingested_fields(logs, group, since_s),
        lambda found: set(found) == set(_MESSAGES) and all(found.values()),
        what=f"all {len(_MESSAGES)} events becoming queryable with transformed fields",
        budget_s=300,
        every_s=15,
    )
    for message, want_fields in _MESSAGES.items():
        assert fields[message] == want_fields, (
            f"ingested event {message!r} carries fields {fields[message]!r}, expected {want_fields!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

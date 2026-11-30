"""grok-date-eu-captures-slash-dot-and-dash-dates-on-ingest."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-date-eu-captures-slash-dot-and-dash-dates-on-ingest"
GROUP = "transformers"
SERVICES = ["logs"]

_PATTERN = '%{DATE_EU:date}'
# Each ingested message and the fields the grok processor is documented to extract from it.
_EXPECTED = {
    '23/11/2024': {'date': '23/11/2024'},
    '1.01.24': {'date': '1.01.24'},
    '05-6-2023': {'date': '05-6-2023'},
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A grok DATE_EU capture stores a day-month-year date verbatim whether it is separated by
    slashes, dots or dashes, with one- or two-digit day and month, as TestTransformer reports.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-date-eu-")
    stream = "dates"
    config = [{"grok": {"match": _PATTERN}}]

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)
    stored = _wait_for(
        lambda: logs.get_transformer(logGroupIdentifier=group)["transformerConfig"],
        lambda cfg: cfg == config,
        what="GetTransformer returning the grok processor",
        budget_s=60,
        every_s=2,
    )
    assert stored == config, f"stored transformer {stored!r}, expected {config!r}"

    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    since_s = int(time.time()) - 60
    now_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(_EXPECTED)],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    # Insights indexing and the transformed view of a record both lag ingestion: poll until every
    # event is queryable and each one the pattern matches shows its fields.
    fields = _wait_for(
        lambda: _ingested_fields(logs, group, since_s),
        lambda found: set(found) == set(_EXPECTED)
        and all(found[m] for m, want in _EXPECTED.items() if want),
        what=f"all {len(_EXPECTED)} events becoming queryable with their transformed fields",
        budget_s=300,
        every_s=15,
    )
    for message, want in _EXPECTED.items():
        assert fields[message] == want, (
            f"ingested event {message!r} carries fields {fields[message]!r}, expected {want!r}"
        )

    tested = logs.test_transformer(transformerConfig=config, logEventMessages=list(_EXPECTED))
    outputs = {
        t["eventMessage"]: json.loads(t["transformedEventMessage"])
        for t in tested["transformedLogs"]
    }
    for message, want in _EXPECTED.items():
        assert outputs.get(message) == want, (
            f"TestTransformer turned {message!r} into {outputs.get(message)!r}, expected {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

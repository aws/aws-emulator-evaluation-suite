"""grok-loglevel-names-each-severity-spelling-on-ingest."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-loglevel-names-each-severity-spelling-on-ingest"
GROUP = "transformers"
SERVICES = ["logs"]

# Spellings the LOGLEVEL pattern documents (full words, abbreviations, upper case) and a
# lower-case abbreviation it also accepts.
_LEVEL_WORDS = ["Warning", "ERR", "Critical", "Emergency", "WARN", "crit"]
_NOT_A_LEVEL = "verbose"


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


def _insights_rows(logs, groups, query, since_s):
    """Rows of one finished Insights query over ``groups``, each row a field->value dict."""
    query_id = logs.start_query(
        logGroupIdentifiers=groups,
        startTime=since_s,
        endTime=int(time.time()) + 300,
        queryString=query,
    )["queryId"]
    for _ in range(10):
        page = logs.get_query_results(queryId=query_id)
        if page["status"] in ("Complete", "Failed", "Cancelled", "Timeout", "Unknown"):
            assert page["status"] == "Complete", f"Insights query ended {page['status']!r}: {page!r}"
            return [{f["field"]: f["value"] for f in row} for row in page["results"]]
        time.sleep(3)
    raise AssertionError(f"Insights query {query!r} did not finish within its polls")


def _poll_rows(logs, groups, query, since_s, want):
    """Re-run the query until it returns ``want`` rows; indexing a fresh group takes a while."""
    rows = []
    for attempt in range(10):
        rows = _insights_rows(logs, groups, query, since_s)
        if len(rows) >= want:
            return rows
        time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError(f"expected {want} rows from {query!r}, last saw {len(rows)}: {rows!r}")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A grok LOGLEVEL transformer names the severity of every documented spelling on ingest,
    leaves a line without a level unparsed, and a group with no transformer parses nothing.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    parsed = ctx.unique_name("sim2real-grok-lvl-")
    plain = ctx.unique_name("sim2real-grok-lvl-plain-")
    stream = "severity-lines"
    marker = ctx.unique_name("lvlrun")

    for group in (parsed, plain):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                      "ResourceNotFoundException")
        )
        logs.create_log_stream(logGroupName=group, logStreamName=stream)

    config = [{"grok": {"match": "%{LOGLEVEL:severity} %{GREEDYDATA:detail}"}}]
    logs.put_transformer(logGroupIdentifier=parsed, transformerConfig=config)
    echoed = logs.get_transformer(logGroupIdentifier=parsed)["transformerConfig"]
    assert echoed == config, f"GetTransformer returned {echoed!r}, expected {config!r}"

    lines = {word: f"{word} {marker} {i}" for i, word in enumerate(_LEVEL_WORDS + [_NOT_A_LEVEL])}
    since_s = int(time.time()) - 300
    base_ms = int(time.time() * 1000)
    events = [{"timestamp": base_ms + i, "message": m} for i, m in enumerate(lines.values())]
    for group in (parsed, plain):
        resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
        assert "rejectedLogEventsInfo" not in resp, f"PutLogEvents rejected events: {resp!r}"

    query = f'fields @message, @log, severity, detail | filter @message like "{marker}"'
    rows = _poll_rows(logs, [parsed, plain], query, since_s, 2 * len(lines))
    assert len(rows) == 2 * len(lines), (
        f"expected each of {len(lines)} lines once per group, got {len(rows)} rows: {rows!r}"
    )
    by_group = {parsed: {}, plain: {}}
    for row in rows:
        group = row["@log"].split(":", 1)[1]
        by_group[group][row["@message"]] = row

    for word in _LEVEL_WORDS:
        row = by_group[parsed][lines[word]]
        assert row.get("severity") == word, (
            f"LOGLEVEL should capture {word!r} from {lines[word]!r}; the row was {row!r}"
        )
        expected_detail = lines[word].split(" ", 1)[1]
        assert row.get("detail") == expected_detail, (
            f"GREEDYDATA should capture {expected_detail!r} after the level; the row was {row!r}"
        )

    unmatched = by_group[parsed][lines[_NOT_A_LEVEL]]
    assert "severity" not in unmatched and "detail" not in unmatched, (
        f"{_NOT_A_LEVEL!r} is no log level, so the line must stay unparsed; got {unmatched!r}"
    )
    assert sorted(by_group[parsed]) == sorted(lines.values()), (
        f"the transformed group stores {sorted(by_group[parsed])!r}, expected the raw lines "
        f"{sorted(lines.values())!r}"
    )

    for message, row in by_group[plain].items():
        assert "severity" not in row and "detail" not in row, (
            f"a group with no transformer must not extract fields from {message!r}; got {row!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

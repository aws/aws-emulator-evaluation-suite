"""put-transformer-empty-delete-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-transformer-empty-delete-key-rejected"
GROUP = "transformer-validation"
SERVICES = ["logs"]


def _gone_ok(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _pipeline(*delete_keys: str) -> list[dict]:
    return [{"parseJSON": {}}, {"deleteKeys": {"withKeys": list(delete_keys)}}]


def _transformed_record(logs, group: str, marker: str) -> dict:
    """The transformed record of the one event carrying ``marker``, found through Insights."""
    now = int(time.time())
    for attempt in range(14):
        query_id = logs.start_query(
            logGroupIdentifiers=[group],
            startTime=now - 600,
            endTime=now + 600,
            queryString=f"fields @ptr | filter @message like /{marker}/ | limit 5",
        )["queryId"]
        for _ in range(10):
            page = logs.get_query_results(queryId=query_id)
            if page["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
                break
            time.sleep(2)
        assert page["status"] == "Complete", f"the Insights query ended as {page['status']!r}"
        rows = [{f["field"]: f["value"] for f in row} for row in page["results"]]
        if rows:
            assert len(rows) == 1, f"one event carries the marker, but the query found {len(rows)}"
            return logs.get_log_record(logRecordPointer=rows[0]["@ptr"])["logRecord"]
        # Insights indexes a fresh log group a minute or more after ingestion: back off between queries.
        time.sleep(min(2**attempt, 15))
    raise AssertionError("the ingested event never became visible to an Insights query")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A deleteKeys processor naming an empty key is refused and stores no transformer, while a
    one-character key, its shortest legal neighbour, is stored and strips that key on ingest.
    """
    logs = ctx.client("logs")
    unchecked = ctx.client("logs", config=Config(parameter_validation=False))
    group = ctx.unique_name("sim2real-behav-xfdel-")
    stream = "events"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    got = _refusal(lambda: unchecked.put_transformer(
        logGroupIdentifier=group, transformerConfig=_pipeline("")))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'transformerConfig.2.member.deleteKeys.withKeys' "
        "failed to satisfy constraint: Member must satisfy constraint: "
        "[Member must have length greater than or equal to 1]",
    ), f"an empty deleteKeys key was answered with {got!r}"

    after = logs.get_transformer(logGroupIdentifier=group)
    after.pop("ResponseMetadata", None)
    assert after == {"transformerConfig": []}, (
        f"after the refused put, the group's transformer reads as {after!r}"
    )

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_pipeline("s"))
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_transformer(logGroupIdentifier=group),
                            "ResourceNotFoundException"))
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == _pipeline("s"), f"the stored transformer is {stored!r}"

    marker = ctx.unique_name("m")
    raw = json.dumps({"s": "hidden", "keep": "shown", "marker": marker})
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": raw}],
    )
    record = _transformed_record(logs, group, marker)
    assert record.get("keep") == "shown", f"the transformed record is {record!r}"
    assert record.get("marker") == marker, f"the transformed record is {record!r}"
    assert "s" not in record, f"the deleted key survived the transform: {record!r}"
    assert record.get("@message") == raw, (
        f"the raw event must be kept as written; @message is {record.get('@message')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

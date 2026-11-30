"""grok-posint-twenty-first-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-posint-twenty-first-pattern-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

CAP = 20


def _posint_match(count: int) -> str:
    return " ".join(f"%{{POSINT:p{i}}}" for i in range(1, count + 1))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but should have been refused: {got!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _insights_row(logs, group: str, fields: list[str], start_s: int) -> dict:
    """The first Logs Insights row carrying every one of ``fields``, polled while ingest settles."""
    query = "fields " + ", ".join(fields)
    for attempt in range(6):
        qid = logs.start_query(
            logGroupNames=[group], startTime=start_s - 120, endTime=start_s + 600,
            queryString=query,
        )["queryId"]
        for _ in range(8):
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert res["status"] == "Complete", f"Insights query ended {res['status']!r}"
        for raw in res["results"]:
            row = {c["field"]: c["value"] for c in raw}
            if all(f in row for f in fields):
                return row
        # Ingested events reach Insights a few seconds after PutLogEvents returns.
        time.sleep(min(5 * (attempt + 1), 20))
    raise AssertionError(f"no Insights row carried the fields {fields!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok processor takes at most 20 POSINT patterns: 21 is refused by PutTransformer and
    TestTransformer, the stored transformer is unchanged, and 20 parse ingested integers.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-posint-")
    stream = "ingest"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    at_cap = [{"grok": {"match": _posint_match(CAP)}}]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_cap)
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == at_cap, f"the 20-pattern transformer read back as {stored!r}"

    over_cap = [{"grok": {"match": _posint_match(CAP + 1)}}]
    want = ("InvalidParameterException", "Grok parser supports a maximum of 20 patterns")
    got = _refused(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=over_cap))
    assert got == want, f"PutTransformer with 21 POSINT patterns gave {got!r}, expected {want!r}"

    after = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert after == at_cap, f"a refused PutTransformer changed the stored config to {after!r}"

    sample = " ".join(["5"] * (CAP + 1))
    got = _refused(lambda: logs.test_transformer(
        transformerConfig=over_cap, logEventMessages=[sample]))
    assert got == want, f"TestTransformer with 21 POSINT patterns gave {got!r}, expected {want!r}"

    # Clock-derived integers, so the parsed values cannot come from a canned answer.
    base = int(time.time()) % 900000 + 1000
    numbers = [str(base + 37 * i) for i in range(1, CAP + 1)]
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": now_ms, "message": " ".join(numbers)}],
    )
    fields = [f"p{i}" for i in range(1, CAP + 1)]
    row = _insights_row(logs, group, fields, now_ms // 1000)
    parsed = [row[f] for f in fields]
    assert parsed == numbers, f"Insights saw {parsed!r} for the ingested integers {numbers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

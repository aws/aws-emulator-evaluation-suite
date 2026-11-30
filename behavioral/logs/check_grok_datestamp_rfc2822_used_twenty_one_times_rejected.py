"""grok-datestamp-rfc2822-used-twenty-one-times-rejected."""
from __future__ import annotations

import json
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-datestamp-rfc2822-used-twenty-one-times-rejected"
GROUP = "transformer-grok-limits"
SERVICES = ["logs"]

PATTERN = "DATESTAMP_RFC2822"
# The documented RFC 2822 form, with a numeric zone offset.
SAMPLES = ["Mon, 15 May 2023 14:30:00 +0530"]
LIMIT = 20

_KEYS = list(string.ascii_lowercase[: LIMIT + 1])
_VALUES = [SAMPLES[i % len(SAMPLES)] for i in range(LIMIT + 1)]


def _grok(uses: int) -> list[dict]:
    match = ";".join(f"%{{{PATTERN}:{k}}}" for k in _KEYS[:uses])
    return [{"grok": {"match": match}}]


def _line(uses: int) -> str:
    return ";".join(_VALUES[:uses])


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; succeeding is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, code: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] != code:
                raise

    return _run


def _insights_row(logs, group: str, since_s: int, keys: list[str]) -> dict:
    """The one ingested event of ``group`` as Logs Insights returns its parsed fields."""
    deadline = time.monotonic() + 200
    pause = 1.0
    while True:
        qid = logs.start_query(
            logGroupName=group,
            startTime=since_s,
            endTime=int(time.time()) + 60,
            queryString="fields " + ", ".join(keys) + " | limit 5",
        )["queryId"]
        while True:
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"the Insights query stayed {res['status']!r}")
            time.sleep(2)
        assert res["status"] == "Complete", f"the Insights query ended {res['status']!r}"
        rows = [{f["field"]: f["value"] for f in r} for r in res["results"]]
        if rows and keys[-1] in rows[0]:
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no parsed event became queryable in {group}: {rows!r}")
        # Insights indexes a fresh group's events with a lag; re-query with a doubling pause.
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """One grok match may use %{DATESTAMP_RFC2822} 20 times, each parsed at test and ingest;
    a 21st use is refused by TestTransformer and PutTransformer and stores no transformer.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-datestamp-rfc2822-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _gone_ok(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    expected = dict(zip(_KEYS[:LIMIT], _VALUES[:LIMIT]))

    tested = logs.test_transformer(transformerConfig=_grok(LIMIT), logEventMessages=[_line(LIMIT)])
    outputs = tested["transformedLogs"]
    assert len(outputs) == 1, f"one test message should give one result, got {outputs!r}"
    parsed = json.loads(outputs[0]["transformedEventMessage"])
    assert parsed == expected, f"20 uses of %{{{PATTERN}}} parsed to {parsed!r}, not {expected!r}"

    over = _refusal(
        lambda: logs.test_transformer(
            transformerConfig=_grok(LIMIT + 1), logEventMessages=[_line(LIMIT + 1)]
        )
    )
    want = ("InvalidParameterException", f"Grok parser supports a maximum of {LIMIT} patterns")
    assert over == want, f"TestTransformer with 21 uses answered {over!r}, not {want!r}"

    put_over = _refusal(
        lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=_grok(LIMIT + 1))
    )
    assert put_over == want, f"PutTransformer with 21 uses answered {put_over!r}, not {want!r}"
    held = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert held == [], f"the refused transformer was stored anyway: {held!r}"

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_grok(LIMIT))
    ctx.on_cleanup(
        _gone_ok(
            lambda: logs.delete_transformer(logGroupIdentifier=group), "ResourceNotFoundException"
        )
    )
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == _grok(LIMIT), f"GetTransformer returned {held!r}, not the 20-use config"

    stream = "events"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    ctx.on_cleanup(
        _gone_ok(
            lambda: logs.delete_log_stream(logGroupName=group, logStreamName=stream),
            "ResourceNotFoundException",
        )
    )
    since_s = int(time.time()) - 300
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": _line(LIMIT)}],
    )
    row = _insights_row(logs, group, since_s, _KEYS[:LIMIT])
    ingested = {k: row.get(k) for k in _KEYS[:LIMIT]}
    assert ingested == expected, f"the ingested event parsed to {ingested!r}, not {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

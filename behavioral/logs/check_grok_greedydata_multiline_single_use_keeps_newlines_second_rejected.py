"""grok-greedydata-multiline-single-use-keeps-newlines-second-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-greedydata-multiline-single-use-keeps-newlines-second-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

MULTILINE_CAP = 1
SINGLE = [{"grok": {"match": "%{WORD:level} %{GREEDYDATA_MULTILINE:trace}"}}]
DOUBLE = [{"grok": {"match": "%{GREEDYDATA_MULTILINE:head}|%{GREEDYDATA_MULTILINE:rest}"}}]


def _code_and_text(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"accepted where a refusal was expected: {answer!r}")


def _group_gone(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _insights_row(logs, group: str, names: list[str], at_s: int) -> dict:
    """An Insights row holding every field of ``names``, re-queried while indexing catches up."""
    for attempt in range(6):
        qid = logs.start_query(logGroupNames=[group], startTime=at_s - 300, endTime=at_s + 300,
                               queryString="fields " + ", ".join(names))["queryId"]
        res = {"status": "Scheduled", "results": []}
        for _ in range(15):
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert res["status"] == "Complete", f"the Insights query ended {res['status']!r}"
        for result in res["results"]:
            cells = {c["field"]: c["value"] for c in result}
            if all(n in cells for n in names):
                return cells
        # An event just written appears in Insights after a brief indexing delay.
        time.sleep(4 * (attempt + 1))
    raise AssertionError(f"no Insights row contained {names!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """GREEDYDATA_MULTILINE may appear once in a grok match: one use is stored and captures a
    multi-line event body with its newlines on ingest, and a second use is refused unstored.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("grok-multiline-")
    stream = "traces"

    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_group_gone(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    body = "worker stopped\n  at step one\n  at step two"
    line = "ERROR " + body
    want = {"level": "ERROR", "trace": body}

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=SINGLE)
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == SINGLE, f"the single-use transformer was stored as {stored!r}"

    tried = logs.test_transformer(transformerConfig=SINGLE, logEventMessages=[line])
    parsed = json.loads(tried["transformedLogs"][0]["transformedEventMessage"])
    got = {k: parsed.get(k) for k in want}
    assert got == want, f"TestTransformer captured {got!r}, expected {want!r}"

    refused = ("InvalidParameterException", "Pattern 'GREEDYDATA_MULTILINE' is used more than"
               f" the allowed limit of {MULTILINE_CAP} times")
    seen = _code_and_text(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                       transformerConfig=DOUBLE))
    assert seen == refused, f"PutTransformer with two GREEDYDATA_MULTILINE answered {seen!r}"
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == SINGLE, f"after the refused update the transformer reads {stored!r}"

    seen = _code_and_text(lambda: logs.test_transformer(
        transformerConfig=DOUBLE, logEventMessages=["top|" + body]))
    assert seen == refused, f"TestTransformer with two GREEDYDATA_MULTILINE answered {seen!r}"

    ts_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": ts_ms, "message": line}])
    cells = _insights_row(logs, group, list(want), ts_ms // 1000)
    ingested = {k: cells[k] for k in want}
    assert ingested == want, f"the ingested event carried {ingested!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

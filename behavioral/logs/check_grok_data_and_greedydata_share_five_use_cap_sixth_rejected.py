"""grok-data-and-greedydata-share-five-use-cap-sixth-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-data-and-greedydata-share-five-use-cap-sixth-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

SHARED_CAP = 5


def _mixed_grok(lazy: int, greedy: int) -> list[dict]:
    """``lazy`` comma-led DATA captures, then ``greedy`` semicolon-led GREEDYDATA captures."""
    head = ",".join(f"%{{DATA:d{i}}}" for i in range(1, lazy + 1))
    tail = ";".join(f"%{{GREEDYDATA:g{i}}}" for i in range(1, greedy + 1))
    return [{"grok": {"match": f"{head},{tail}"}}]


def _refusal_pair(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"accepted although a refusal was expected: {answer!r}")


def _delete_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _row_with(logs, group: str, names: list[str], near_s: int) -> dict:
    """Cells of an Insights row holding every name, re-asked while a new event is indexed."""
    for attempt in range(6):
        qid = logs.start_query(logGroupNames=[group], startTime=near_s - 300,
                               endTime=near_s + 300,
                               queryString="fields " + ", ".join(names))["queryId"]
        answer = {"status": "Scheduled", "results": []}
        for _ in range(15):
            answer = logs.get_query_results(queryId=qid)
            if answer["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert answer["status"] == "Complete", f"Insights query ended {answer['status']!r}"
        for result in answer["results"]:
            cells = {c["field"]: c["value"] for c in result}
            if all(n in cells for n in names):
                return cells
        # Insights lists an ingested event after a short indexing delay.
        time.sleep(4 * (attempt + 1))
    raise AssertionError(f"Insights returned no row with {names!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """DATA and GREEDYDATA draw on one five-use grok budget: three DATA plus two GREEDYDATA are
    stored and split an ingested event, while four DATA plus two GREEDYDATA are refused unstored.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("grok-shared-cap-")
    stream = "mixed"

    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_delete_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    line = "alpha,bravo,charlie,delta one;echo two"
    want = {"d1": "alpha", "d2": "bravo", "d3": "charlie", "g1": "delta one", "g2": "echo two"}

    within = _mixed_grok(3, 2)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=within)
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == within, f"the five-use mixed transformer was stored as {stored!r}"

    tried = logs.test_transformer(transformerConfig=within, logEventMessages=[line])
    parsed = json.loads(tried["transformedLogs"][0]["transformedEventMessage"])
    got = {k: parsed.get(k) for k in want}
    assert got == want, f"TestTransformer split the line as {got!r}, expected {want!r}"

    beyond = _mixed_grok(4, 2)
    pooled = "URI, URIPARAM, URIPATHPARAM, SPACE, DATA, GREEDYDATA, GREEDYDATA_MULTILINE"
    refused = ("InvalidParameterException",
               f"Field 'match' cannot exceed {SHARED_CAP} patterns from the set {{{pooled}}}")
    seen = _refusal_pair(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                      transformerConfig=beyond))
    assert seen == refused, f"PutTransformer with four DATA and two GREEDYDATA answered {seen!r}"
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == within, f"after the refused update the transformer reads {stored!r}"

    seen = _refusal_pair(lambda: logs.test_transformer(
        transformerConfig=beyond, logEventMessages=["zulu," + line]))
    assert seen == refused, f"TestTransformer with four DATA and two GREEDYDATA answered {seen!r}"

    ts_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": ts_ms, "message": line}])
    cells = _row_with(logs, group, list(want), ts_ms // 1000)
    ingested = {k: cells[k] for k in want}
    assert ingested == want, f"the ingested event carried {ingested!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

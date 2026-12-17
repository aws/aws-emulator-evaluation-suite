"""grok-urihost-five-hosts-stored-sixth-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-urihost-five-hosts-stored-sixth-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

URIHOST_CAP = 5
PORT = "8443"


def _grok_of(count: int) -> list[dict]:
    """One grok processor holding ``count`` space-separated URIHOST captures named h1..hN."""
    return [{"grok": {"match": " ".join(f"%{{URIHOST:h{i}}}" for i in range(1, count + 1))}}]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {answer!r}")


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _indexed_row(logs, group: str, fields: list[str], since_s: int) -> dict:
    """The first Insights row carrying every name in ``fields``, re-queried while indexing lags."""
    query = "fields " + ", ".join(fields)
    for attempt in range(6):
        qid = logs.start_query(logGroupNames=[group], startTime=since_s - 300,
                               endTime=since_s + 300, queryString=query)["queryId"]
        status, rows = "Scheduled", []
        for _ in range(15):
            page = logs.get_query_results(queryId=qid)
            status, rows = page["status"], page["results"]
            if status not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert status == "Complete", f"the Insights query ended {status!r}"
        for row in rows:
            cells = {c["field"]: c["value"] for c in row}
            if all(f in cells for f in fields):
                return cells
        # A freshly ingested event reaches Insights after a short indexing delay.
        time.sleep(4 * (attempt + 1))
    raise AssertionError(f"no Insights row held all of {fields!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok match may hold URIHOST at most 5 times: five are stored and split hosts on ingest,
    the last host keeping its port and the port also captured alone; a sixth is refused unstored.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("urihost-cap-")
    stream = "edge"

    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    hosts = [f"node{chr(ord('a') + i)}.example.com" for i in range(URIHOST_CAP)]
    hosts[-1] = f"{hosts[-1]}:{PORT}"
    line = " ".join(hosts)

    at_cap = _grok_of(URIHOST_CAP)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_cap)
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == at_cap, f"the five-URIHOST transformer was stored as {stored!r}"

    tried = logs.test_transformer(transformerConfig=at_cap, logEventMessages=[line])
    parsed = json.loads(tried["transformedLogs"][0]["transformedEventMessage"])
    want = {f"h{i + 1}": h for i, h in enumerate(hosts)}
    want["port"] = PORT
    got = {k: parsed.get(k) for k in want}
    assert got == want, f"TestTransformer split the hosts as {got!r}, expected {want!r}"

    over_cap = _grok_of(URIHOST_CAP + 1)
    refused = ("InvalidParameterException",
               f"Pattern 'URIHOST' is used more than the allowed limit of {URIHOST_CAP} times")
    seen = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                 transformerConfig=over_cap))
    assert seen == refused, f"PutTransformer with six URIHOST captures answered {seen!r}"
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == at_cap, f"after the refused update the transformer reads {stored!r}"

    seen = _refusal(lambda: logs.test_transformer(
        transformerConfig=over_cap, logEventMessages=[line + " nodez.example.com"]))
    assert seen == refused, f"TestTransformer with six URIHOST captures answered {seen!r}"

    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": now_ms, "message": line}])
    cells = _indexed_row(logs, group, list(want), now_ms // 1000)
    ingested = {k: cells[k] for k in want}
    assert ingested == want, f"the ingested event was transformed to {ingested!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

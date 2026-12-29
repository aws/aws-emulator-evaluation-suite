"""grok-ip-five-captures-split-ingested-event-sixth-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-ip-five-captures-split-ingested-event-sixth-refused"
GROUP = "transformer"
SERVICES = ["logs"]

IP_CAP = 5
ADDRESSES = ["198.51.100.23", "2001:db8:aa::5", "192.0.2.200", "2001:db8:1:2:3:4:5:6",
             "203.0.113.9"]


def _ip_grok(count: int) -> list[dict]:
    """One grok processor with ``count`` space-separated IP captures named addr1..addrN."""
    return [{"grok": {"match": " ".join(f"%{{IP:addr{i}}}" for i in range(1, count + 1))}}]


def _refused_with(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; raises if AWS accepts it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _insights_cells(ctx, logs, group: str, fields: list[str], send) -> dict:
    """Field values of the first Insights row carrying every name in ``fields``.

    Each attempt ingests the event again through ``send``, which returns its epoch seconds.
    """
    left = ctx.time_left()
    budget = 150.0 if left is None else max(5.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + budget
    query = "fields " + ", ".join(fields) + " | limit 10"
    for attempt in range(8):
        # A transformer newly put may not yet apply to the next event, so each try ingests anew.
        around_s = send()
        qid = logs.start_query(logGroupName=group, startTime=around_s - 600,
                               endTime=around_s + 600, queryString=query)["queryId"]
        status, results = "Scheduled", []
        for _ in range(20):
            page = logs.get_query_results(queryId=qid)
            status, results = page["status"], page["results"]
            if status not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert status == "Complete", f"the Insights query finished as {status!r}"
        for row in results:
            cells = {c["field"]: c["value"] for c in row}
            if all(f in cells for f in fields):
                return cells
        if time.monotonic() > deadline:
            break
        # A freshly ingested event becomes queryable after a short indexing delay.
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError(f"no Insights row of {group!r} carried all of {fields!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok transformer may use IP five times: five captures split an ingested event into
    IPv4 and IPv6 fields, and a sixth is refused without replacing the stored transformer.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-grokip-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    stream = "ingest"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    five = _ip_grok(IP_CAP)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=five)
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == five, f"the five-IP transformer reads back as {held!r}"

    six = _ip_grok(IP_CAP + 1)
    expected = ("InvalidParameterException",
                f"Pattern 'IP' is used more than the allowed limit of {IP_CAP} times")
    got = _refused_with(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                     transformerConfig=six))
    assert got == expected, f"PutTransformer with six IP captures was refused as {got!r}"
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == five, f"after the refused six-IP update the transformer reads {held!r}"

    def send() -> int:
        ts_ms = int(time.time() * 1000)
        logs.put_log_events(logGroupName=group, logStreamName=stream,
                            logEvents=[{"timestamp": ts_ms, "message": " ".join(ADDRESSES)}])
        return ts_ms // 1000

    want = {f"addr{i}": ip for i, ip in enumerate(ADDRESSES, start=1)}
    cells = _insights_cells(ctx, logs, group, list(want), send)
    seen = {k: cells[k] for k in want}
    assert seen == want, f"the ingested event was split as {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

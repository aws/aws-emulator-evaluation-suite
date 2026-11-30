"""grok-windowsmac-twenty-captures-transform-ingested-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-windowsmac-twenty-captures-transform-ingested-event"
GROUP = "transformer-grok"
SERVICES = ["logs"]


def _macs(count: int) -> list[str]:
    """Hyphenated hexadecimal MAC addresses, distinct in their last two octets."""
    return [f"02-00-5E-10-{i:02X}-{0xA0 + i:02X}" for i in range(count)]


def _mac_match(count: int) -> str:
    return " ".join(f"%{{WINDOWSMAC:nic{i:02d}}}" for i in range(count))


def _code_and_message(call):
    """Run ``call`` expecting a ClientError and return (code, message); success fails."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the call returned {reply!r}")


def _query_records(logs, group: str, marker: str, start_s: int) -> list[dict]:
    """Every record Logs Insights finds carrying ``marker``, each read through GetLogRecord."""
    qid = logs.start_query(
        logGroupName=group, startTime=start_s - 300, endTime=int(time.time()) + 300,
        queryString=f"fields @ptr | filter @message like /{marker}/ | limit 20",
    )["queryId"]
    for _ in range(30):
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            break
        time.sleep(1.5)
    assert res["status"] == "Complete", f"the Insights query ended {res['status']!r}"
    records = []
    for row in res["results"]:
        for cell in row:
            if cell["field"] != "@ptr":
                continue
            try:
                records.append(logs.get_log_record(logRecordPointer=cell["value"])["logRecord"])
            except ClientError as exc:
                # A pointer can expire before it is read; the next round queries afresh.
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    return records


def _first_transformed(logs, group: str, stream: str, marker: str, raw: str) -> dict:
    """Ingest ``raw`` once per round until a record of it comes back transformed.

    A newly stored transformer applies to ingestion shortly after PutTransformer returns.
    """
    start_s = int(time.time())
    deadline = time.monotonic() + 360
    rounds = 0
    while rounds < 20 and time.monotonic() < deadline:
        rounds += 1
        logs.put_log_events(logGroupName=group, logStreamName=stream,
                            logEvents=[{"timestamp": int(time.time() * 1000), "message": raw}])
        # fixed-wait: gives each round's event time to be indexed before it is queried.
        time.sleep(15)
        for record in _query_records(logs, group, marker, start_s):
            if "nic00" in record:
                return record
    raise AssertionError("no ingested event came back transformed by the stored grok transformer")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A stored grok transformer with twenty WINDOWSMAC captures turns an ingested event into twenty
    fields; a twenty-first capture is refused and the stored transformer keeps transforming.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-mac-")
    stream = "nic-inventory"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _drop(name=group) -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    # The run-unique marker is a literal of the match, so the line is matched whole by 20 captures.
    marker = ctx.unique_name("macrun").replace("-", "")
    config = [{"grok": {"match": f"{marker} {_mac_match(20)}"}}]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)

    refused = _code_and_message(lambda: logs.put_transformer(
        logGroupIdentifier=group, transformerConfig=[{"grok": {"match": f"{marker} {_mac_match(21)}"}}]))
    assert refused == ("InvalidParameterException",
                       "Grok parser supports a maximum of 20 patterns"), (
        f"twenty-one WINDOWSMAC captures gave {refused!r}"
    )
    current = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert current == config, f"the refused put replaced the transformer with {current!r}"

    macs = _macs(20)
    raw = f"{marker} " + " ".join(macs)
    expected = {f"nic{i:02d}": mac for i, mac in enumerate(macs)}
    dry = logs.test_transformer(transformerConfig=current, logEventMessages=[raw])
    dry_fields = json.loads(dry["transformedLogs"][0]["transformedEventMessage"])
    assert dry_fields == expected, f"a dry run of the stored transformer gave {dry_fields!r}"

    record = _first_transformed(logs, group, stream, marker, raw)
    captured = {k: v for k, v in record.items() if k.startswith("nic")}
    assert captured == expected, (
        f"the transformed record carried {captured!r}, expected the twenty MACs {expected!r}"
    )
    assert record.get("@message") == raw, (
        f"@message on the record is {record.get('@message')!r}, expected the raw line {raw!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

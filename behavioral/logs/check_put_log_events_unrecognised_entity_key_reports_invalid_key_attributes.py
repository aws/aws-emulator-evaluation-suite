"""put-log-events-unrecognised-entity-key-reports-invalid-key-attributes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-unrecognised-entity-key-reports-invalid-key-attributes"
GROUP = "entity"
SERVICES = ["logs"]

_ENTITY_PREFIX = "@entity."


def _drop_group(logs, name):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _rows_by_message(logs, group, want: set, budget_s: float) -> dict:
    """Insights rows keyed by @message, re-querying until every wanted message is indexed."""
    deadline = time.monotonic() + budget_s
    seen: dict = {}
    while True:
        qid = logs.start_query(
            logGroupName=group, startTime=0, endTime=4102444800,
            queryString="fields @message, @ptr | limit 50",
        )["queryId"]
        while True:
            out = logs.get_query_results(queryId=qid)
            if out["status"] in ("Complete", "Failed", "Cancelled", "Timeout"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"query on {group!r} still {out['status']!r} at the deadline")
            time.sleep(1)
        assert out["status"] == "Complete", f"Insights query ended {out['status']!r}"
        seen = {}
        for row in out["results"]:
            cells = {c["field"]: c["value"] for c in row}
            seen[cells.get("@message")] = cells.get("@ptr")
        if want <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"indexed messages {sorted(seen)!r}; still missing {sorted(want - set(seen))!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entity whose keyAttributes carry a key outside the documented set is reported as
    InvalidKeyAttributes and not attached, while its events are still ingested and a valid
    entity in the same stream is attached to its event record.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-entkey-")
    stream = "entity-writer"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    service_name = group.rsplit("-", 1)[-1]
    cases = [
        ("control", {"Type": "Service", "Name": service_name, "Environment": "checkout"}, None),
        ("extra-key", {"Type": "Service", "Name": service_name, "Colour": "teal"},
         "InvalidKeyAttributes"),
        ("identifier-on-service", {"Type": "Service", "Name": service_name, "Identifier": "node-7"},
         "InvalidKeyAttributes"),
    ]
    stamp = int(time.time() * 1000) - 5000
    messages = {}
    for offset, (label, keys, want) in enumerate(cases):
        message = f"{label} line for {service_name}"
        messages[label] = message
        resp = logs.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": stamp + offset, "message": message}],
            entity={"keyAttributes": keys},
        )
        got = resp.get("rejectedEntityInfo")
        expected = None if want is None else {"errorType": want}
        assert got == expected, f"{label}: rejectedEntityInfo was {got!r}, expected {expected!r}"
        assert "rejectedLogEventsInfo" not in resp, (
            f"{label}: the events themselves were rejected: {resp['rejectedLogEventsInfo']!r}"
        )

    pointers = _rows_by_message(logs, group, set(messages.values()), budget_s=150)

    control = logs.get_log_record(logRecordPointer=pointers[messages["control"]])["logRecord"]
    assert control.get("@message") == messages["control"], f"control record was {control!r}"
    attached = {k: v for k, v in control.items() if k.startswith(_ENTITY_PREFIX)}
    assert attached == {
        "@entity.KeyAttributes.Type": "Service",
        "@entity.KeyAttributes.Name": service_name,
        "@entity.KeyAttributes.Environment": "checkout",
    }, f"the accepted entity surfaced as {attached!r}"

    for label in ("extra-key", "identifier-on-service"):
        record = logs.get_log_record(logRecordPointer=pointers[messages[label]])["logRecord"]
        assert record.get("@message") == messages[label], f"{label} record was {record!r}"
        leaked = sorted(k for k in record if k.startswith(_ENTITY_PREFIX))
        assert leaked == [], f"{label}: a rejected entity still surfaced fields {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""insights-filter-sees-masked-message-and-unmask-sees-original."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-sees-masked-message-and-unmask-sees-original"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_EMAIL = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"


def _drop(undo, *gone):
    """Cleanup that raises unless ``undo`` succeeds or answers one of the ``gone`` codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return go


def _spend(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(20.0, min(want, left - 40.0))


def _table(logs, query: str, group: str, span, budget: float):
    """Rows of a finished query as field->value dicts, without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=span[0], endTime=span[1], queryString=query)["queryId"]
    stop = time.monotonic() + budget
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        assert time.monotonic() < stop, f"{query!r} was {res['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{query!r} finished {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


def _masked_form(original: str, address: str, masked: str) -> bool:
    """True when ``masked`` is ``original`` with ``address`` replaced by a run of asterisks."""
    before, after = original.split(address)
    middle = masked[len(before):len(masked) - len(after)] if masked.startswith(before) and masked.endswith(after) else ""
    return bool(middle) and set(middle) == {"*"}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under a data protection policy masking email addresses, Insights filters match @message in its
    masked form, so an address is found only by filtering on unmask(@message), which holds the event
    as written.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unmask.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/mask-sensitive-log-data.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqunm-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    policy = {
        "Name": ctx.unique_name("sim2real-hide-mail-"),
        "Version": "2021-06-01",
        "Statement": [
            {"Sid": "audit-mail", "DataIdentifier": [_EMAIL], "Operation": {"Audit": {"FindingsDestination": {}}}},
            {"Sid": "mask-mail", "DataIdentifier": [_EMAIL], "Operation": {"Deidentify": {"MaskConfig": {}}}},
        ],
    }
    logs.put_data_protection_policy(logGroupIdentifier=group, policyDocument=json.dumps(policy))

    # The policy takes effect at ingest shortly after the put: write warm-up events to their own
    # stream until one reads back masked, then write the graded events under the live policy.
    logs.create_log_stream(logGroupName=group, logStreamName="warmup")
    live = False
    for n in range(20):
        logs.put_log_events(
            logGroupName=group, logStreamName="warmup",
            logEvents=[{"timestamp": int(time.time() * 1000), "message": f"warmup {n} probe@example.com"}],
        )
        back = logs.get_log_events(logGroupName=group, logStreamName="warmup", startFromHead=False, limit=1)
        if back["events"] and "probe@example.com" not in back["events"][0]["message"]:
            live = True
            break
        time.sleep(2)
    assert live, "no event written under the data protection policy was ever stored masked"

    logs.create_log_stream(logGroupName=group, logStreamName="graded")
    t = int(time.time() * 1000)
    written = ["signin user=ops@example.com ok", "signin user=dev@example.com ok", "heartbeat ok"]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="graded",
        logEvents=[{"timestamp": t + i, "message": m} for i, m in enumerate(written)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    span = (now - 900, now + 60)
    budget = _spend(ctx, 150.0)

    by_raw = ("fields @message, unmask(@message) as raw | filter @logStream = 'graded'"
              " | filter raw like /ops@example\\.com/")
    until = time.monotonic() + budget
    while True:
        rows = _table(logs, by_raw, group, span, budget)
        if len(rows) == 1 or time.monotonic() >= until:
            break
        time.sleep(2)  # ingested events become queryable shortly after the put
    assert len(rows) == 1, f"{by_raw!r} returned {rows!r}, expected exactly the ops@example.com event"
    assert rows[0]["raw"] == written[0], f"unmask(@message) gave {rows[0]['raw']!r}, expected {written[0]!r}"
    assert _masked_form(written[0], "ops@example.com", rows[0]["@message"]), (
        f"@message beside it was {rows[0]['@message']!r}, expected {written[0]!r} with the address masked"
    )

    # The event is queryable (above), so an empty answer here is the filter reading the masked text.
    by_message = "fields @message | filter @logStream = 'graded' | filter @message like /ops@example\\.com/"
    rows = _table(logs, by_message, group, span, budget)
    assert rows == [], f"{by_message!r} matched {rows!r}; a filter on @message must see only the masked form"

    masked = "filter @logStream = 'graded' | filter @message like /\\*{3}/ | stats count() as n"
    until = time.monotonic() + budget
    while True:
        rows = _table(logs, masked, group, span, budget)
        if rows == [{"n": "2"}] or time.monotonic() >= until:
            break
        time.sleep(2)  # the batch's other events become queryable alongside the first
    assert rows == [{"n": "2"}], f"{masked!r} returned {rows!r}, expected the two sign-ins counted masked"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

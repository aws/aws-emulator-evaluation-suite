"""insights-unmask-function-returns-the-original-of-a-masked-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unmask-function-returns-the-original-of-a-masked-event"
GROUP = "insights"
SERVICES = ["logs"]

_EMAIL_ID = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _masking_policy(name):
    """A data protection policy that masks email addresses and sends audit findings nowhere."""
    return json.dumps(
        {
            "Name": name,
            "Version": "2021-06-01",
            "Statement": [
                {
                    "Sid": "find-email",
                    "DataIdentifier": [_EMAIL_ID],
                    "Operation": {"Audit": {"FindingsDestination": {}}},
                },
                {
                    "Sid": "hide-email",
                    "DataIdentifier": [_EMAIL_ID],
                    "Operation": {"Deidentify": {"MaskConfig": {}}},
                },
            ],
        }
    )


def _finished(logs, group, query, window):
    """Start ``query`` over ``group`` and return the GetQueryResults answer once it is terminal."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid or ""), f"StartQuery returned queryId {qid!r}, not a UUID"
    deadline = time.monotonic() + 90
    while True:
        answer = logs.get_query_results(queryId=qid)
        if answer["status"] in _TERMINAL:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} still {answer['status']!r} after 90 s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a log group whose data protection policy masks email addresses, a query returns @message
    masked while unmask(@message) in the same row returns the event exactly as it was written.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unmask.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqum-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.put_data_protection_policy(
        logGroupIdentifier=group, policyDocument=_masking_policy(ctx.unique_name("sim2real-mask-"))
    )
    stored = logs.get_data_protection_policy(logGroupIdentifier=group)
    named = [st.get("DataIdentifier") for st in json.loads(stored["policyDocument"])["Statement"]]
    assert named == [[_EMAIL_ID], [_EMAIL_ID]], f"the stored policy's statements name {named!r}"

    # The policy applies at ingest and goes live shortly after the put returns; write a probe
    # event until one is stored masked, so the graded event below is written under the policy.
    logs.create_log_stream(logGroupName=group, logStreamName="probe")
    stored_probe = None
    for attempt in range(12):
        logs.put_log_events(
            logGroupName=group,
            logStreamName="probe",
            logEvents=[{"timestamp": int(time.time() * 1000), "message": f"probe {attempt} ops@example.com"}],
        )
        latest = logs.get_log_events(
            logGroupName=group, logStreamName="probe", startFromHead=False, limit=1
        )["events"]
        stored_probe = latest[0]["message"] if latest else None
        if stored_probe and "ops@example.com" not in stored_probe:
            break
        time.sleep(min(2 * 1.5**attempt, 20))
    assert stored_probe and "ops@example.com" not in stored_probe, (
        f"the masking policy never applied to a new event; last probe was stored as {stored_probe!r}"
    )

    logs.create_log_stream(logGroupName=group, logStreamName="signins")
    original = "signin ok for jdoe@example.com from console"
    logs.put_log_events(
        logGroupName=group,
        logStreamName="signins",
        logEvents=[{"timestamp": int(time.time() * 1000) - 30_000, "message": original}],
    )
    now_s = int(time.time())
    window = (now_s - 600, now_s + 120)

    query = "fields @message, unmask(@message) as raw | filter @message like /signin ok/"
    rows = []
    for _attempt in range(10):
        answer = _finished(logs, group, query, window)
        assert answer["status"] == "Complete", f"{query!r} ended {answer['status']!r}"
        rows = [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in answer["results"]]
        if rows:
            break
        time.sleep(2 + _attempt)
    assert len(rows) == 1, f"{query!r} returned {rows!r}, expected the one event written"
    row = rows[0]
    assert row["raw"] == original, f"unmask(@message) gave {row['raw']!r}, expected {original!r}"
    assert "jdoe@example.com" not in row["@message"], (
        f"@message must be masked by the policy, got {row['@message']!r}"
    )
    assert row["@message"].startswith("signin ok for ") and row["@message"].endswith(" from console"), (
        f"masking must replace only the address, @message was {row['@message']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

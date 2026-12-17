"""insights-display-of-a-field-some-events-lack-omits-it-from-those-rows."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-display-of-a-field-some-events-lack-omits-it-from-those-rows"
GROUP = "insights-query"
SERVICES = ["logs"]

# Shipments; only some carry a `carrier`, and every one carries a `weight` that is never displayed.
_SHIPMENTS = [
    {"sid": "s1", "carrier": "north", "weight": 3},
    {"sid": "s2", "weight": 7},
    {"sid": "s3", "carrier": "south", "weight": 1},
    {"sid": "s4", "weight": 9},
    {"sid": "s5", "carrier": "north", "weight": 4},
]


def _gone_is_fine(undo):
    """Run a delete; only ResourceNotFoundException counts as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _settle(logs, query_id: str, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] not in ("Scheduled", "Running"):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {answer['status']!r} after {budget_s}s")
        time.sleep(1)


def _rows(logs, group: str, window: dict, text: str) -> list[dict]:
    """Rows of ``text`` as field -> value maps, without the record pointer."""
    qid = logs.start_query(logGroupName=group, queryString=text, **window)["queryId"]
    answer = _settle(logs, qid)
    assert answer["status"] == "Complete", f"{text!r} ended {answer['status']!r}, expected 'Complete'"
    return [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in answer["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`display sid, carrier` emits carrier only on the rows of events that have one, leaves it
    out of the other rows, and never emits the undisplayed `weight`.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Display.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-dispabs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_is_fine(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="dock")

    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="dock",
        logEvents=[
            {"timestamp": now_ms - 45_000 + i, "message": json.dumps(s)}
            for i, s in enumerate(_SHIPMENTS)
        ],
    )
    window = {"startTime": now_ms // 1000 - 600, "endTime": now_ms // 1000 + 300}

    # Control without display: every row carries weight, so its absence below is display's doing.
    deadline = time.monotonic() + 180
    while True:
        full = _rows(logs, group, window, "fields sid, carrier, weight | sort sid asc")
        if len(full) == len(_SHIPMENTS):
            break
        assert time.monotonic() < deadline, f"after 180s only {len(full)} of {len(_SHIPMENTS)} rows returned"
        time.sleep(2)
    weights = [r.get("weight") for r in full]
    assert weights == [str(s["weight"]) for s in _SHIPMENTS], (
        f"without display the rows carry weights {weights!r}, expected {[s['weight'] for s in _SHIPMENTS]!r}"
    )

    shown = _rows(logs, group, window, "sort sid asc | display sid, carrier")
    want = [{k: s[k] for k in ("sid", "carrier") if k in s} for s in _SHIPMENTS]
    assert shown == want, f"'display sid, carrier' gave rows {shown!r}; expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

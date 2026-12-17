"""insights-sort-second-key-orders-ties-of-the-first."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sort-second-key-orders-ties-of-the-first"
GROUP = "query-grammar"
SERVICES = ["logs"]

# Distinct ranks inside each crew, so the second key alone decides the order within a crew.
_ROWS = [
    {"crew": "north", "rank": 3},
    {"crew": "east", "rank": 1},
    {"crew": "north", "rank": 9},
    {"crew": "east", "rank": 7},
    {"crew": "east", "rank": 4},
    {"rank": 5},
]
_FINISHED = {"Complete", "Failed", "Cancelled", "Timeout"}


def _gone_ok(undo):
    """Cleanup that tolerates only a group that is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _answer(logs, group: str, window: tuple[int, int], text: str) -> list[dict]:
    """Rows of a finished query, each as a field -> value map without the record pointer."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    deadline = time.monotonic() + 120
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _FINISHED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query {text!r} still {got['status']!r} after 120 s")
        time.sleep(1)
    assert got["status"] == "Complete", f"query {text!r} ended {got['status']!r}"
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in got["results"]]


def _expected(crew_desc: bool, rank_desc: bool) -> list[tuple]:
    """Order by crew, then by rank among equal crews; a row lacking crew leads ascending."""
    present = [r for r in _ROWS if "crew" in r]
    present.sort(key=lambda r: r["rank"], reverse=rank_desc)
    present.sort(key=lambda r: r["crew"], reverse=crew_desc)
    pairs = [(r["crew"], str(r["rank"])) for r in present]
    missing = [(None, str(r["rank"])) for r in _ROWS if "crew" not in r]
    return pairs + missing if crew_desc else missing + pairs


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """sort with two keys orders rows by the first and breaks its ties by the second, each in its
    own direction; a row lacking the first key sorts first ascending and last descending.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqsort2-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="crews")

    stamp = int(time.time() * 1000) - 30_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="crews",
        logEvents=[{"timestamp": stamp + i, "message": json.dumps(r)} for i, r in enumerate(_ROWS)],
    )
    window = (int(time.time()) - 600, int(time.time()) + 300)

    # Ingestion is eventually consistent: wait until every planted event is queryable.
    counted = None
    for _ in range(20):
        counted = _answer(logs, group, window, "stats count(*) as n")
        if counted == [{"n": str(len(_ROWS))}]:
            break
        time.sleep(2)
    else:
        raise AssertionError(f"Insights never counted {len(_ROWS)} events; last answer {counted!r}")

    for crew_dir, rank_dir in (("asc", "desc"), ("desc", "asc")):
        text = f"fields crew, rank | sort crew {crew_dir}, rank {rank_dir}"
        rows = _answer(logs, group, window, text)
        got = [(r.get("crew"), r.get("rank")) for r in rows]
        want = _expected(crew_dir == "desc", rank_dir == "desc")
        assert got == want, f"{text!r} returned (crew, rank) {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

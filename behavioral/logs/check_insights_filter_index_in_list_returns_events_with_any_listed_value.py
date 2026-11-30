"""insights-filter-index-in-list-returns-events-with-any-listed-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-filter-index-in-list-returns-events-with-any-listed-value"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_TENANTS = ["t-amber", "t-birch", "t-cedar", "t-delta", "t-ember"]


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so only the resource's own absent codes are tolerated; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _finish(logs, query_id: str, *, budget_s: float = 90.0) -> dict:
    """GetQueryResults until the query leaves Scheduled/Running; raises if it never does."""
    stop = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=query_id)
        if out["status"] in _DONE:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"query stayed {out['status']!r} for {budget_s}s")
        time.sleep(1.0)


def _tenants(logs, query: str, window: dict, want: int) -> list[str]:
    """The ``tenant`` column of ``query``, re-run until it holds ``want`` rows or more."""
    stop = time.monotonic() + 180.0
    while True:
        try:
            qid = logs.start_query(queryString=query, **window)["queryId"]
        except ClientError as exc:
            raise AssertionError(f"StartQuery refused {query!r}: {exc.response['Error']!r}") from exc
        out = _finish(logs, qid)
        assert out["status"] == "Complete", f"{query!r} ended {out['status']!r}, expected 'Complete'"
        got = [
            next((f["value"] for f in r if f["field"] == "tenant"), None) for r in out["results"]
        ]
        if len(got) >= want or time.monotonic() > stop:
            return got
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a group whose index policy names `tenant`, `filterIndex tenant in [...]` returns the
    events carrying any listed value, and the `=` form returns only the one value's event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-FilterIndex.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqfin-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.put_index_policy(
        logGroupIdentifier=group, policyDocument=json.dumps({"Fields": ["tenant"]})
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda g=group: logs.delete_index_policy(logGroupIdentifier=g),
            "ResourceNotFoundException",
        )
    )
    logs.create_log_stream(logGroupName=group, logStreamName="api")
    base_ms = int(time.time() * 1000) - 30_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="api",
        logEvents=[
            {"timestamp": base_ms + i, "message": json.dumps({"tenant": t, "seq": i})}
            for i, t in enumerate(_TENANTS)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), (
        f"PutLogEvents rejected events: {put['rejectedLogEventsInfo']!r}"
    )
    now_s = int(time.time())
    window = {"logGroupNames": [group], "startTime": now_s - 900, "endTime": now_s + 60}

    listed = _tenants(
        logs,
        'filterIndex tenant in ["t-birch", "t-delta"] | fields tenant | sort seq asc',
        window,
        2,
    )
    assert listed == ["t-birch", "t-delta"], (
        f"filterIndex with an in-list returned tenants {listed!r}; expected ['t-birch', 't-delta']"
    )

    single = _tenants(
        logs, 'filterIndex tenant = "t-cedar" | fields tenant | sort seq asc', window, 1
    )
    assert single == ["t-cedar"], (
        f"filterIndex with '=' returned tenants {single!r}; expected ['t-cedar']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

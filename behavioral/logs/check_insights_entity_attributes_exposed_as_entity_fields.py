"""insights-entity-attributes-exposed-as-entity-fields."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-entity-attributes-exposed-as-entity-fields"
GROUP = "insights"
SERVICES = ['logs']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """Bounded retry on an observable condition. RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _make_group(ctx, logs, prefix: str, **kw) -> str:
    group = ctx.unique_name(prefix)
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK}, **kw)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    return group


_TERMINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
#: Seconds kept back from the runner's remaining time for the last query of a re-run loop.
_QUERY_RESERVE_S = 10.0


def _run_query(logs, groups, query: str, *, timeout_s: float = 120.0) -> dict:
    now = int(time.time())
    qid = logs.start_query(
        logGroupNames=groups, startTime=now - 3600, endTime=now + 300, queryString=query
    )["queryId"]
    return _poll_until(
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] in _TERMINAL,
        timeout_s=timeout_s, interval_s=1.0, description=f"query {query!r} reaches a terminal status",
    )


def _rows(resp) -> list[dict]:
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in resp["results"]]


def _query_until(ctx, logs, groups, query: str, predicate, *, what: str, budget_s: float = 180.0) -> list[dict]:
    """Ingestion is eventually consistent: re-run the query until its rows satisfy ``predicate``.
    A query that ends Failed is graded at once, because a Failed query never becomes Complete."""
    left = ctx.time_left()
    if left is not None:
        # One query's time is kept back, so the last query completes before the runner stops the check.
        budget_s = max(1.0, min(budget_s, left - 5.0 - _QUERY_RESERVE_S))
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        resp = _run_query(logs, groups, query, timeout_s=_budget_s(ctx, 120.0))
        assert resp["status"] == "Complete", (
            f"{what}: {query!r} ended {resp['status']!r}; a documented query must complete"
        )
        rows = _rows(resp)
        if predicate(rows):
            return rows
        last = rows
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {query!r} never returned the expected rows in {budget_s}s; last={last!r}")
        time.sleep(min(3.0, max(0.0, deadline - time.monotonic())))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entity sent with PutLogEvents is accepted and its key attributes and attributes are
    queryable as flattened @entity.* system fields."""
    logs = ctx.client("logs")
    group = _make_group(ctx, logs, "sim2real-behav-lqent-")
    logs.create_log_stream(logGroupName=group, logStreamName="s")
    resp = logs.put_log_events(
        logGroupName=group, logStreamName="s",
        logEvents=[{"timestamp": int(time.time() * 1000) - 60_000, "message": "entity line"}],
        entity={"keyAttributes": {"Type": "Service", "Name": "PetClinic", "Environment": "test"},
                "attributes": {"PlatformType": "AWS::EC2", "EC2.InstanceId": "i-1234567890abcdef0"}},
    )
    assert not resp.get("rejectedEntityInfo"), f"entity rejected: {resp['rejectedEntityInfo']!r}"
    query = ("fields @entity.KeyAttributes.Type as t, @entity.KeyAttributes.Name as n, "
             "@entity.Attributes.PlatformType as p")
    rows = _query_until(ctx, logs, [group], query, lambda r: bool(r) and any(r), what="@entity fields")
    assert rows == [{"t": "Service", "n": "PetClinic", "p": "AWS::EC2"}], (
        f"@entity fields were {rows!r}; expected Type=Service, Name=PetClinic, PlatformType=AWS::EC2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

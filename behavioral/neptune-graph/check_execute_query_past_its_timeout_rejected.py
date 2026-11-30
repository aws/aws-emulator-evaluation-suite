"""execute-query-past-its-timeout-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-past-its-timeout-rejected"
GROUP = "query-limits"
SERVICES = ["neptune-graph"]

# Two chained UNWINDs over a million values each: 10^12 rows, far past a 50 ms deadline.
_SLOW = "UNWIND range(1, 1000000) AS a UNWIND range(1, 1000000) AS b RETURN count(*) AS rows_{tag}"

_GRAPH_READY_S = 1500.0
_GRAPH_GONE_S = 900.0


def _wait_for(probe, done, *, budget_s, what):
    """Read ``probe()`` until ``done(value)`` holds, backing off from 2 s to 20 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _budget(ctx, cap_s):
    """A wait bounded by the time the runner still allows, so the wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _graph_status(ng, graph_id):
    try:
        return ng.get_graph(graphIdentifier=graph_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_graph(ng, graph_id):
    """Delete the graph without a final snapshot once it has settled, then wait until it is gone."""
    settled = _wait_for(
        lambda: _graph_status(ng, graph_id),
        lambda s: s in ("AVAILABLE", "FAILED", "STOPPED", "GONE"),
        budget_s=_GRAPH_GONE_S,
        what="a settled graph status",
    )
    if settled != "GONE":
        try:
            ng.delete_graph(graphIdentifier=graph_id, skipSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_for(lambda: _graph_status(ng, graph_id), lambda s: s == "GONE", budget_s=_GRAPH_GONE_S,
              what="graph deletion")


def _new_graph(ctx, ng):
    """An empty 16 m-NCU graph with no replica whose data plane answers only SigV4-signed calls."""
    graph_id = ng.create_graph(
        graphName=ctx.unique_name("sim2real-ngq-"),
        provisionedMemory=16,
        replicaCount=0,
        publicConnectivity=True,
        deletionProtection=False,
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda gid=graph_id: _drop_graph(ng, gid))
    status = _wait_for(
        lambda: _graph_status(ng, graph_id),
        lambda s: s in ("AVAILABLE", "FAILED"),
        budget_s=_budget(ctx, _GRAPH_READY_S),
        what="graph AVAILABLE",
    )
    assert status == "AVAILABLE", f"the new graph settled in {status!r}, expected 'AVAILABLE'"
    return graph_id


def _cypher(q, graph_id, text, params=None, timeout_ms=None):
    """The ``results`` rows of one openCypher ExecuteQuery."""
    kwargs = {"graphIdentifier": graph_id, "queryString": text, "language": "OPEN_CYPHER"}
    if params is not None:
        kwargs["parameters"] = params
    if timeout_ms is not None:
        kwargs["queryTimeoutMilliseconds"] = timeout_ms
    return json.loads(q.execute_query(**kwargs)["payload"].read())["results"]


def _refusal(fn):
    """``(code, message, reason)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response.get("reason")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {out!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A query that outruns queryTimeoutMilliseconds fails with UnprocessableException QUERY_TIMEOUT, while
    queries inside their timeout, before and after it, return their rows.
    """
    ng = ctx.client("neptune-graph")
    # One attempt per request: a resent query would run a second time on the graph.
    q = ctx.client("neptune-graph", config=Config(retries={"total_max_attempts": 1}, read_timeout=180))
    graph_id = _new_graph(ctx, ng)
    tag = uuid.uuid4().hex[:12]

    quick = _cypher(q, graph_id, "RETURN 1 AS one", timeout_ms=10000)
    assert quick == [{"one": 1}], f"a query inside a 10 s timeout returned {quick!r}"

    slow_text = _SLOW.format(tag=tag)
    got = _refusal(lambda: _cypher(q, graph_id, slow_text, timeout_ms=50))
    want = ("UnprocessableException", "Operation terminated (deadline exceeded)", "QUERY_TIMEOUT")
    assert got == want, f"a query past its 50 ms timeout answered {got!r}, expected {want!r}"

    again = _cypher(q, graph_id, "UNWIND range(1, 10) AS a RETURN count(*) AS rows")
    assert again == [{"rows": 10}], f"after the timeout a query with no timeout returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

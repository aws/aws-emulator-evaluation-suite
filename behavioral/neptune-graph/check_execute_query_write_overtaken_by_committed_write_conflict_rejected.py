"""execute-query-write-overtaken-by-committed-write-conflict-rejected."""
from __future__ import annotations

import json
import re
import threading
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-write-overtaken-by-committed-write-conflict-rejected"
GROUP = "query-isolation"
SERVICES = ["neptune-graph"]

# The long write sets n.v first, then grinds through 10^12 generated rows before it could commit.
_LONG_WRITE = (
    "MATCH (n:Counter {k: $k}) SET n.v = 1 WITH n "
    "UNWIND range(1, 1000000) AS a UNWIND range(1, 1000000) AS b WITH n, count(*) AS rows RETURN n.v AS v"
)
_SHORT_WRITE = "MATCH (n:Counter {k: $k}) SET n.v = $v RETURN n.v AS v"
_READ = "MATCH (n:Counter {k: $k}) RETURN n.v AS v"
_LONG_WRITE_TIMEOUT_MS = 300000
# The graph names each query it runs with a lowercase hyphenated UUID.
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The conflict message ends with a live count of transactions rolling back, so only its form is fixed.
_CONFLICT_MESSAGE = re.compile(
    re.escape("Operation failed due to conflicting concurrent operations (please retry), ")
    + r"\d+ transactions are currently rolling back\."
)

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


def _in_background(q, graph_id, text, params, timeout_ms):
    """Run one ExecuteQuery on a thread; the returned dict gains ``results`` or ``error`` when it ends."""
    outcome = {}

    def body():
        try:
            outcome["results"] = _cypher(q, graph_id, text, params=params, timeout_ms=timeout_ms)
        except ClientError as exc:
            err = exc.response["Error"]
            outcome["error"] = (err["Code"], err["Message"], exc.response.get("reason"))

    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    return thread, outcome


def _listed(q, graph_id, marker, state):
    """The ListQueries entry in ``state`` whose text carries ``marker``, else None."""
    for item in q.list_queries(graphIdentifier=graph_id, maxResults=20, state=state)["queries"]:
        if marker in item.get("queryString", ""):
            return item
    return None


def _cancel_quietly(q, graph_id, query_id):
    """Cancel a query this check started; an id the graph no longer tracks answers ValidationException."""
    try:
        q.cancel_query(graphIdentifier=graph_id, queryId=query_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A running write overtaken by a committed write of the same property fails with ConflictException
    CONCURRENT_MODIFICATION or ends serialized, and the property holds the last committer's value.
    """
    # Conflicts are detected per property and concurrent SETs of one property never both apply, but
    # which writer loses is not promised, so each serialized ending is accepted with its own value:
    # https://docs.aws.amazon.com/neptune-analytics/latest/userguide/query-isolation-level.html
    ng = ctx.client("neptune-graph")
    q = ctx.client("neptune-graph", config=Config(retries={"total_max_attempts": 1}, read_timeout=360))
    graph_id = _new_graph(ctx, ng)
    key = uuid.uuid4().hex
    seeded = _cypher(q, graph_id, "CREATE (n:Counter {k: $k, v: 0}) RETURN n.v AS v", params={"k": key})
    assert seeded == [{"v": 0}], f"seeding the node returned {seeded!r}"

    thread, outcome = _in_background(q, graph_id, _LONG_WRITE, {"k": key}, _LONG_WRITE_TIMEOUT_MS)
    ctx.on_cleanup(lambda: thread.join(timeout=30))
    live = _wait_for(lambda: _listed(q, graph_id, "SET n.v = 1 WITH n", "RUNNING"), lambda item: item is not None,
                     budget_s=_budget(ctx, 60.0), what="the long write listed as RUNNING")
    query_id = live["id"]
    assert _QUERY_ID.fullmatch(query_id), (
        f"ListQueries named the long write with an id shaped {re.sub(r'[0-9a-f]', 'h', query_id)!r}, expected a UUID"
    )
    ctx.on_cleanup(lambda qid=query_id: _cancel_quietly(q, graph_id, qid))

    second = _cypher(q, graph_id, _SHORT_WRITE, params={"k": key, "v": 2})
    assert second == [{"v": 2}], f"the second write, sent while the long write ran, returned {second!r}"

    thread.join(timeout=_budget(ctx, _LONG_WRITE_TIMEOUT_MS / 1000 + 30))
    assert not thread.is_alive(), "the long write was still running after its own timeout"
    error = outcome.get("error")
    if error is None:
        # Serialized after the second write: the long write committed last, so its value stands.
        assert outcome.get("results") == [{"v": 1}], f"the long write returned {outcome!r}, expected [{{'v': 1}}]"
        expected = 1
    elif error[0] == "ConflictException":
        assert error[2] == "CONCURRENT_MODIFICATION" and _CONFLICT_MESSAGE.fullmatch(error[1]), (
            f"the overtaken long write was refused with {error!r}, expected CONCURRENT_MODIFICATION and "
            f"a message matching {_CONFLICT_MESSAGE.pattern!r}"
        )
        expected = 2
    else:
        # The second write was ordered first and the long write ran on to its own deadline.
        want = ("UnprocessableException", "Operation terminated (deadline exceeded)", "QUERY_TIMEOUT")
        assert error == want, f"the overtaken long write ended with {error!r}, expected a conflict or {want!r}"
        expected = 2

    after = _cypher(q, graph_id, _READ, params={"k": key})
    assert after == [{"v": expected}], f"after both writes ended the node holds {after!r}, expected v={expected}"

    retried = _cypher(q, graph_id, _SHORT_WRITE, params={"k": key, "v": 3})
    assert retried == [{"v": 3}], f"the write of v=3 with no concurrent writer returned {retried!r}"
    final = _cypher(q, graph_id, _READ, params={"k": key})
    assert final == [{"v": 3}], f"after the uncontended write the node holds {final!r}, expected v=3"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

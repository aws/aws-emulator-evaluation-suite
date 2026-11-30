"""result-pages-partition-the-complete-row-set."""
from __future__ import annotations

import collections
import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "result-pages-partition-the-complete-row-set"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]
_ID_SHAPE = re.compile(r"^[a-z0-9-]{1,64}$")

_LABELS = ("p1", "p2", "p3", "p4", "p5")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded_window() -> str:
    """A `@timestamp` predicate from one hour ago to five minutes ahead, joined to a contradiction
    so it matches no record and count(*) is 0 whatever the account holds."""
    now = datetime.datetime.now(datetime.timezone.utc)
    lo = (now - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hi = (now + datetime.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"`@timestamp` BETWEEN to_timestamp('{lo}') AND to_timestamp('{hi}') AND 1 = 0"


def _until_settled(ctx, cwo, query_id: str) -> dict:
    """Poll GetTelemetryQueryResults until the query leaves Running; raise at the deadline."""
    left = ctx.time_left()
    limit = 120.0 if left is None else max(1.0, min(120.0, left - 5.0))
    deadline = time.monotonic() + limit
    while True:
        answer = cwo.get_telemetry_query_results(queryId=query_id, maxResults=1000)
        if answer["status"] != "Running":
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"query still Running after {limit:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Paging a finished query's results with a small maxResults returns every row exactly once.

    Each page holds at most maxResults rows, and the pages together equal the single-page answer.
    Reference: https://docs.aws.amazon.com/cloudwatch-omni/latest/APIReference/API_GetTelemetryQueryResults.html
    """
    cwo = ctx.client("cloudwatchomni")
    session = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-pages-")
    )["sessionId"]
    ctx.on_cleanup(
        _teardown(
            lambda sid=session: cwo.stop_telemetry_query_session(sessionId=sid),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(session, str) and _ID_SHAPE.match(session), (
        f"StartTelemetryQuerySession minted a sessionId of shape {type(session).__name__}"
        f" length {len(str(session))}, not 1-64 of [a-z0-9-]"
    )

    window = _bounded_window()
    sql = " UNION ALL ".join(
        f"SELECT '{label}' AS label, count(*) + {i * i} AS n FROM default WHERE {window}"
        for i, label in enumerate(_LABELS, start=1)
    )
    query_id = cwo.start_telemetry_query(sessionId=session, queryString=sql)["queryId"]
    assert isinstance(query_id, str) and _ID_SHAPE.match(query_id), (
        f"StartTelemetryQuery minted a queryId of shape {type(query_id).__name__}"
        f" length {len(str(query_id))}, not 1-64 of [a-z0-9-]"
    )

    whole = _until_settled(ctx, cwo, query_id)
    assert whole["status"] == "Complete", f"query ended as {whole['status']!r}, not 'Complete'"
    expected = collections.Counter((label, str(i * i)) for i, label in enumerate(_LABELS, start=1))
    got_whole = collections.Counter((r.get("label"), r.get("n")) for r in whole["rows"])
    assert got_whole == expected, (
        f"one page of up to 1000 rows held {sorted(got_whole.elements())!r}, "
        f"expected {sorted(expected.elements())!r}"
    )
    assert not whole.get("nextToken"), "a page holding every row still offered a nextToken"

    paged: collections.Counter = collections.Counter()
    sizes = []
    token = None
    for _ in range(len(_LABELS) + 2):
        kwargs = {"queryId": query_id, "maxResults": 2}
        if token:
            kwargs["nextToken"] = token
        page = cwo.get_telemetry_query_results(**kwargs)
        sizes.append(len(page["rows"]))
        paged.update((r.get("label"), r.get("n")) for r in page["rows"])
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"paging never ended; page sizes so far {sizes!r}")

    assert all(n <= 2 for n in sizes), f"a page exceeded maxResults=2: page sizes {sizes!r}"
    assert len(sizes) >= 3, f"five rows at two per page came back in {len(sizes)} page(s): {sizes!r}"
    assert paged == got_whole, (
        f"pages joined to {sorted(paged.elements())!r}, "
        f"but the single page held {sorted(got_whole.elements())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

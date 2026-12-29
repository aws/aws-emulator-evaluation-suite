"""insights-fields-without-separating-comma-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-fields-without-separating-comma-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# Positions in a refusal count from the scoped query AWS builds: 50 characters plus the group name.
_SCOPE_LEN = 50
_SERVICE_PART = "(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; Request ID: "
_END_PART = "; Proxy: null)"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _undo(fn, *gone):
    """Cleanup for ``fn``: only the named not-found codes are swallowed."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refused_with(logs, **request):
    """The (code, message) StartQuery answers ``request`` with; an accepted query raises."""
    try:
        ok = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=ok["queryId"])
    raise AssertionError(f"{request['queryString']!r} started as query {ok['queryId']!r}")


def _finished(logs, qid, budget_s=90.0):
    """Field maps of each result row of ``qid`` (no @ptr) after it ends, which must be Complete."""
    stop = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] not in ("Scheduled", "Running"):
            assert out["status"] == "Complete", f"query {qid!r} ended {out['status']!r}"
            return [{e["field"]: e["value"] for e in r if e["field"] != "@ptr"} for r in out["results"]]
        if time.monotonic() > stop:
            raise AssertionError(f"query {qid!r} still {out['status']!r} after {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """fields with two field names and no comma between them is refused at StartQuery at the second
    name's first symbol, while the comma-separated list projects both fields of every event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Fields.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-fieldsnocomma-")
    stream = "worker-7"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    seeded = ["job started", "job step 2 of 3", "job finished cleanly", "job metrics flushed"]
    base_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base_ms + n, "message": m} for n, m in enumerate(seeded)],
    )
    span = {"logGroupName": group, "startTime": base_ms // 1000 - 600, "endTime": base_ms // 1000 + 600}

    # Neighbour first: the comma form. Ingestion is asynchronous; retry until all events are seen.
    listed = "fields @message, @logStream"
    started, rows = [], []
    for attempt in range(10):
        qid = logs.start_query(queryString=listed, **span)["queryId"]
        assert isinstance(qid, str) and _UUID.fullmatch(qid), f"StartQuery gave queryId {qid!r}, not a UUID"
        assert qid not in started, f"attempt {attempt + 1} reused the queryId of an earlier query"
        started.append(qid)
        rows = _finished(logs, qid)
        if len(rows) == len(seeded):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off while events land
    pairs = sorted((r.get("@message"), r.get("@logStream")) for r in rows)
    want = sorted((m, stream) for m in seeded)
    assert pairs == want, f"{listed!r} projected {pairs!r}, expected {want!r}"

    juxtaposed = "fields @message @logStream"
    code, message = _refused_with(logs, queryString=juxtaposed, **span)
    at = _SCOPE_LEN + len(group) + juxtaposed.index("@logStream")
    lead = f"unexpected symbol found @ at line 1 and position {at} {_SERVICE_PART}"
    assert code == "MalformedQueryException", f"{juxtaposed!r} drew {code!r}, expected MalformedQueryException"
    assert message.startswith(lead) and message.endswith(_END_PART), (
        f"{juxtaposed!r} was refused with {message!r}, expected {lead!r}<request id>{_END_PART!r}"
    )
    middle = message[len(lead):-len(_END_PART)]
    assert _UUID.fullmatch(middle), f"request id in the refusal is {middle!r}, not a UUID"

    # Effect absent: DescribeQueries for the group shows the started queries and not the refused one.
    known, strings = set(), []
    for _ in range(10):
        queries = logs.describe_queries(logGroupName=group).get("queries", [])
        known = {q["queryId"] for q in queries}
        strings = [q.get("queryString", "") for q in queries]
        if set(started) <= known:
            break
        time.sleep(2.0)
    assert set(started) <= known, f"{len(set(started) - known)} started queries are not listed"
    assert not any(s.endswith(juxtaposed) for s in strings), f"the refused query was listed: {strings!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

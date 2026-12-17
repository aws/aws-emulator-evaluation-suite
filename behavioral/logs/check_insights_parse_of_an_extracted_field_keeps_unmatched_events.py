"""insights-parse-of-an-extracted-field-keeps-unmatched-events."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-parse-of-an-extracted-field-keeps-unmatched-events"
GROUP = "insights"
SERVICES = ["logs"]

# (seq, path) per request line; only /api/<version>/users/<id> paths match the second pattern.
_REQUESTS = [
    ("1", "/api/v1/users/ana"),
    ("2", "/static/logo.png"),
    ("3", "/api/v2/users/bo"),
    ("4", "/api/v2/orders/77"),
    ("5", "/api/v3/users/cy"),
]


def _teardown(undo, *absent_codes):
    """A cleanup where a failed delete raises unless its code is one of ``absent_codes``."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _query_rows(logs, qid, budget_s=90.0):
    """Rows of a finished query as field->value maps, @ptr excluded."""
    deadline = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] not in ("Scheduled", "Running"):
            assert res["status"] == "Complete", f"query ended {res['status']!r}, not Complete"
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {res['status']!r} after {budget_s}s")
        time.sleep(1)


def _split_user_path(path: str):
    """(version, user) when ``path`` reads /api/<version>/users/<user>, else None."""
    parts = path.split("/")
    if len(parts) == 5 and parts[1] == "api" and parts[3] == "users":
        return parts[2], parts[4]
    return None


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A second parse reads a field the first parse extracted: matching events gain its fields,
    and events it does not match stay in the results with the first parse's fields only.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Parse.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-parse-chain-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="edge")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="edge",
        logEvents=[{"timestamp": now_ms + i, "message": f"GET seq={seq} path={path} served"}
                   for i, (seq, path) in enumerate(_REQUESTS)],
    )
    window = {"logGroupName": group, "startTime": now_ms // 1000 - 300, "endTime": now_ms // 1000 + 300}

    query = (
        "parse @message 'seq=* path=* ' as seq, path"
        " | parse path '/api/*/users/*' as version, user"
        " | display seq, path, version, user"
    )
    expected = []
    for seq, path in _REQUESTS:
        row = {"seq": seq, "path": path}
        split = _split_user_path(path)
        if split:
            row.update(version=split[0], user=split[1])
        expected.append(row)

    # Ingested events become queryable eventually; rerun until every seeded line is returned.
    for _ in range(20):
        rows = _query_rows(logs, logs.start_query(queryString=query, **window)["queryId"])
        if len(rows) == len(_REQUESTS):
            break
        time.sleep(2)
    got = sorted(rows, key=lambda r: r.get("seq", ""))
    assert got == expected, f"chained parse returned {got!r}, expected {expected!r}"

    matched = sum(1 for r in got if "user" in r)
    assert matched == 3 and len(got) - matched == 2, (
        f"{matched} of {len(got)} rows carry the second parse's fields; expected 3 matched and 2 kept unmatched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

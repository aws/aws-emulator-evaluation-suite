"""insights-stats-by-clause-left-open-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-by-clause-left-open-rejected"
GROUP = "query-grammar"
SERVICES = ["logs"]

_LANES = ["fast", "slow", "fast", "fast", "slow"]
_LEGAL = "stats count(*) as hits by lane"
# Each is the legal query cut off inside its by clause: a bare by, and a dangling comma.
_OPEN_BY = "stats count(*) as hits by"
_OPEN_LIST = "stats count(*) as hits by lane,"
_OVER = {"Complete", "Failed", "Cancelled", "Timeout"}
# The stable head of the refusal; the position counts from the start of the text the service parses.
_AT_EOF = re.compile(r"unexpected symbol found <EOF> at line 1 and position (\d+)(?: \(|$)")
# The message closes with a parenthesised envelope carrying the backend request id; only its head is graded.
_ENVELOPE = " (Service: "


def _remove_group(logs, name: str):
    """Delete the group; a group already gone is the only refusal tolerated."""

    def act() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return act


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        started = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the malformed query was accepted and started: {started!r}")


def _finish(logs, qid: str, text: str) -> list[dict]:
    """Rows of query ``qid`` once it completes."""
    cutoff = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _OVER:
            break
        if time.monotonic() > cutoff:
            raise AssertionError(f"{text!r} still {res['status']!r} after 120 s")
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in res["results"]]


def _recorded(logs, group: str) -> int:
    """How many queries the service has on record for ``group``, across every page."""
    count, token = 0, None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        count += len(page["queries"])
        token = page.get("nextToken")
        if not token:
            return count


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A stats query whose by clause ends without a field (a bare by, a trailing comma) is refused
    with MalformedQueryException at the end of the query and starts nothing; the closed form runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqopenby-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="lanes")

    begin = int(time.time() * 1000) - 20_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="lanes",
        logEvents=[{"timestamp": begin + i, "message": json.dumps({"lane": v})} for i, v in enumerate(_LANES)],
    )
    lo, hi = int(time.time()) - 600, int(time.time()) + 300
    accepted = 0

    def start(text: str) -> str:
        return logs.start_query(logGroupName=group, startTime=lo, endTime=hi, queryString=text)["queryId"]

    want = {lane: str(_LANES.count(lane)) for lane in set(_LANES)}
    got: dict = {}
    for _ in range(20):
        rows = _finish(logs, start(_LEGAL), _LEGAL)
        accepted += 1
        got = {r.get("lane"): r.get("hits") for r in rows}
        if got == want:
            break
        time.sleep(2)
    else:
        raise AssertionError(f"{_LEGAL!r} never returned {want!r}; last answer {got!r}")

    # A bare by is refused at the end of the text the service parses, past the query's own length.
    code, msg = _refusal(lambda: start(_OPEN_BY))
    found = _AT_EOF.match(msg)
    assert code == "MalformedQueryException" and found, (
        f"{_OPEN_BY!r} was refused with {code!r} {msg!r}, expected MalformedQueryException "
        f"'unexpected symbol found <EOF> at line 1 and position <n>'"
    )
    end = int(found.group(1))
    assert end >= len(_OPEN_BY), f"{_OPEN_BY!r} refused at position {end}, before the query's own end"

    # A dangling comma is refused at its own end: further along by exactly the extra characters.
    code, msg = _refusal(lambda: start(_OPEN_LIST))
    head = msg.split(_ENVELOPE, 1)[0]
    expected = f"unexpected symbol found <EOF> at line 1 and position {end + len(_OPEN_LIST) - len(_OPEN_BY)}"
    assert (code, head) == ("MalformedQueryException", expected), (
        f"{_OPEN_LIST!r} was refused with {code!r} {head!r}, expected MalformedQueryException {expected!r}"
    )

    # The closed by clause still runs after the refusals, and gives the same per-lane counts.
    again = {r.get("lane"): r.get("hits") for r in _finish(logs, start(_LEGAL), _LEGAL)}
    accepted += 1
    assert again == want, f"{_LEGAL!r} after the refusals returned {again!r}, expected {want!r}"

    # Only the accepted queries are on record for the group; the refused ones never started.
    listed = None
    for _ in range(15):
        listed = _recorded(logs, group)
        if listed == accepted:
            break
        time.sleep(2)
    assert listed == accepted, (
        f"DescribeQueries lists {listed!r} queries on the group, but only {accepted} were accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

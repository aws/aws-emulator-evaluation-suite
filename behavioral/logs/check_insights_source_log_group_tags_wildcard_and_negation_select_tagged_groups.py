"""insights-source-log-group-tags-wildcard-and-negation-select-tagged-groups."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-source-log-group-tags-wildcard-and-negation-select-tagged-groups"
GROUP = "logs-insights"
SERVICES = ["logs"]

_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_NO_GROUPS = "No log groups were found for the query."
_TIERS = {"pay-api": 3, "pay-worker": 2, "search-api": 4}


def _gone_ok(undo):
    """Run ``undo``; only the log group's not-found code means it is already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _start(logs, **request):
    """StartQuery's queryId, checked against its documented UUID form where it is read."""
    qid = logs.start_query(**request)["queryId"]
    assert _QID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
    return qid


def _finish(ctx, logs, qid):
    """GetQueryResults once the query is terminal; a wait that runs out raises."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(10.0, min(120.0, left - 30))
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            return got
        assert time.monotonic() < stop, f"query still {got['status']!r} when the wait ran out"
        time.sleep(1)


def _per_group(ctx, logs, window, query):
    """Event counts by log group for ``query``, which names its groups only through SOURCE.

    None while SOURCE selects no group yet: new groups and their tags reach selection eventually.
    """
    try:
        qid = _start(logs, startTime=window[0], endTime=window[1], queryString=query)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) == ("ValidationException", _NO_GROUPS):
            return None
        raise
    got = _finish(ctx, logs, qid)
    assert got["status"] == "Complete", f"{query!r} ended {got['status']!r}"
    out = {}
    for row in got["results"]:
        cells = {c["field"]: c["value"] for c in row}
        owner, sep, name = cells["@log"].partition(":")
        assert (owner, sep) == (ctx.account, ":"), f"@log is not <this account>:<group>: {cells['@log']!r}"
        out[name] = int(cells["n"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`SOURCE logGroupTags` selects log groups by tag: a trailing `*` matches values that start
    with the text before it and a leading `!` matches values other than the one named, each combined
    with a namePrefix; the query reads exactly the selected groups' events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Source.html
    """
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-behav-lgtag-")
    names = {tier: f"{stem}-{tier}" for tier in _TIERS}
    now_ms = int(time.time() * 1000)
    for tier, name in names.items():
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK, "workload": tier})
        ctx.on_cleanup(lambda g=name: _gone_ok(lambda: logs.delete_log_group(logGroupName=g)))
        logs.create_log_stream(logGroupName=name, logStreamName="s")
        logs.put_log_events(logGroupName=name, logStreamName="s", logEvents=[
            {"timestamp": now_ms + i, "message": f"{tier} request {i}"} for i in range(_TIERS[tier])])
    window = (now_ms // 1000 - 300, now_ms // 1000 + 300)
    every = {names[t]: n for t, n in _TIERS.items()}

    # The legal neighbour: namePrefix alone reads every group of this run.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    stop = time.monotonic() + max(10.0, min(240.0, left - 120))
    by_prefix = f"SOURCE logGroups(namePrefix: ['{stem}']) | stats count(*) as n by @log"
    while True:
        got = _per_group(ctx, logs, window, by_prefix)
        if got == every:
            break
        assert time.monotonic() < stop, f"namePrefix alone counted {got!r}, want {every!r}"
        time.sleep(2)

    # Tags reach query selection asynchronously: poll each tag filter to its documented selection.
    cases = (
        ('[{"key":"workload", "values":["pay*"]}]', ("pay-api", "pay-worker")),
        ('[{"key":"workload", "values":["!pay-api"]}]', ("pay-worker", "search-api")),
        ('[{"key":"workload", "values":["search-api", "pay-worker"]}]', ("pay-worker", "search-api")),
    )
    for filters, tiers in cases:
        query = (f"SOURCE logGroups(namePrefix: ['{stem}']) logGroupTags({filters}) "
                 "| stats count(*) as n by @log")
        want = {names[t]: _TIERS[t] for t in tiers}
        while True:
            got = _per_group(ctx, logs, window, query)
            if got == want:
                break
            assert time.monotonic() < stop, f"logGroupTags({filters}) counted {got!r}, want {want!r}"
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

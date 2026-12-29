"""insights-sort-orders-symbols-digit-chunks-and-case-by-unicode."""
from __future__ import annotations

import json
import random
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-sort-orders-symbols-digit-chunks-and-case-by-unicode"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The ascending order the sort page documents: symbols by code point, a leading digit run compared
# with a symbol by code point and with another digit run by length then value, upper case before
# lower case, and pure numbers after every other value. Numbers that differ only by leading zeros
# compare equal, so the list holds one spelling of each.
_ORDER = ["!:", "#", "*%04", "0#", "5A", "111A", "2345_", "@", "@_", "A", "A9876fghj", "a12345hfh",
          "0", "1", "2", "3"]


def _keep_if_absent(delete):
    """Run ``delete``; only a group that no longer exists is tolerated."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _sorted_by(logs, group, text, window, deadline):
    """The `key` column of ``text``'s rows, in the order the finished query returns them."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    assert _QID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            break
        assert time.monotonic() < deadline, f"{text!r} was still {got['status']!r} at its deadline"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [next((c["value"] for c in row if c["field"] == "key"), None) for row in got["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """sort asc reproduces the documented order of symbol, mixed and numeric values whatever order they
    were written in, and sort desc returns that order reversed.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Sort.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqsortchunk-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _keep_if_absent(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="keys")
    # A fixed shuffle so neither write order nor event time matches the sorted order.
    written = list(_ORDER)
    random.Random(17).shuffle(written)
    base = int(time.time() * 1000) - 20_000
    logs.put_log_events(logGroupName=group, logStreamName="keys", logEvents=[
        {"timestamp": base + i * 100, "message": json.dumps({"key": k})} for i, k in enumerate(written)])
    window = (base // 1000 - 300, base // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (150 if left is None else max(30.0, min(150.0, left - 60)))

    while True:
        unsorted = _sorted_by(logs, group, "fields key", window, deadline)
        if len(unsorted) == len(_ORDER):
            break
        assert time.monotonic() < deadline, f"only {len(unsorted)} of {len(_ORDER)} events became queryable"
        time.sleep(2)
    assert sorted(unsorted) == sorted(_ORDER), f"the stored keys were {unsorted!r}"

    ascending = _sorted_by(logs, group, "fields key | sort key asc", window, deadline)
    assert ascending == _ORDER, f"sort key asc gave {ascending!r}; the documented order is {_ORDER!r}"
    descending = _sorted_by(logs, group, "fields key | sort key desc", window, deadline)
    assert descending == _ORDER[::-1], f"sort key desc gave {descending!r}; expected {_ORDER[::-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

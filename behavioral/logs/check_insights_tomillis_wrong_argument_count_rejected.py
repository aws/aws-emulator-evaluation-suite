"""insights-tomillis-wrong-argument-count-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-tomillis-wrong-argument-count-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_RID = re.compile(r"; Request ID: ([0-9a-f-]{36}); Proxy: null\)$")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _cleanup(remove, *absent_codes):
    """A teardown calling ``remove()``; any error but the resource's absent codes propagates."""

    def runner():
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return runner


def _code_and_text(call):
    """What a refused ``call`` answered; if it is accepted the check fails right here."""
    try:
        ok = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery should have refused this query but returned {ok!r}")


def _want(prefix, span, message):
    """``prefix``, the pinned ``span`` and the Logs suffix; only the request id comes from ``message``."""
    rid = _RID.search(message or "")
    return (
        f"{prefix} ({span}) (Service: AWSLogs; Status Code: 400; "
        f"Error Code: MalformedQueryException; Request ID: {rid.group(1) if rid else 'none'}; "
        "Proxy: null)"
    )


def _listed(logs, group):
    items, nxt = [], None
    while True:
        args = {"logGroupName": group}
        if nxt:
            args["nextToken"] = nxt
        resp = logs.describe_queries(**args)
        items.extend(resp["queries"])
        nxt = resp.get("nextToken")
        if not nxt:
            return items


def _values(logs, group, span, text, until):
    qid = logs.start_query(
        logGroupName=group, startTime=span[0], endTime=span[1], queryString=text
    )["queryId"]
    while True:
        resp = logs.get_query_results(queryId=qid)
        if resp["status"] not in ("Scheduled", "Running"):
            assert resp["status"] == "Complete", f"{text!r} ended in {resp['status']!r}"
            return [f["value"] for row in resp["results"] for f in row if f["field"] == "ms"]
        if time.monotonic() > until:
            raise AssertionError(f"{text!r} was still {resp['status']!r} when time ran out")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """toMillis takes exactly one timestamp: toMillis() and toMillis(@timestamp, 1) are refused as
    MalformedQueryException and run nothing, and toMillis(@timestamp) returns the event's epoch ms.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-tomillis-arity-")
    stream = ctx.unique_name("ls-")
    tag = ctx.unique_name("m")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda lg=group: logs.delete_log_group(logGroupName=lg),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    # A millisecond part that is not zero, so a seconds-only conversion cannot match.
    when = int(time.time() * 1000) - 4321
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": when, "message": f"tick {tag}"}],
    )
    span = (when // 1000 - 600, when // 1000 + 60)

    # The reported span counts into the query text AWS rewrites internally, which embeds the log
    # group name; each is pinned for its exact query on a group name of the fixed length built above.
    cases = (
        ("fields toMillis() as ms", "Too Few Arguments", "[86,108]"),
        ("fields toMillis(@timestamp, 1) as ms", "Too Many Arguments", "[86,121]"),
    )
    for text, prefix, expected_span in cases:
        code, message = _code_and_text(
            lambda q=text: logs.start_query(
                logGroupName=group, startTime=span[0], endTime=span[1], queryString=q
            )
        )
        assert code == "MalformedQueryException", f"{text!r} got {code!r}: {message!r}"
        assert message == _want(prefix, expected_span, message), f"{text!r} was refused with {message!r}"
        assert _RID.search(message), f"{text!r} refusal has no request id of the usual shape: {message!r}"
    pending = _listed(logs, group)
    assert pending == [], f"refused queries appeared on the group: {pending!r}"

    # The legal neighbour: exactly one timestamp argument.
    text = f"filter @message like /{tag}/ | fields toMillis(@timestamp) as ms"
    until = time.monotonic() + max(20.0, min(180.0, _time_left(ctx) - 40.0))
    got = []
    for _ in range(8):
        got = _values(logs, group, span, text, until)
        if got or time.monotonic() > until:
            break
        time.sleep(2.0)  # the event may not be searchable yet
    assert len(got) == 1, f"the control query should return one row, got {got!r}"
    assert float(got[0]) == float(when), f"toMillis(@timestamp) gave {got[0]!r}, put {when!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""insights-ispresent-wrong-argument-count-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-ispresent-wrong-argument-count-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# Each refused query with its arity word and the span AWS reports for it. The span counts into the
# query text AWS rewrites internally, which embeds the log group name, so each is pinned for its
# exact query on a group name of the fixed length the check builds.
_REFUSALS = (
    ("filter ispresent()", "Few", "[87,104]"),
    ("filter ispresent(run, opt)", "Many", "[87,112]"),
)
_TAIL = re.compile(r"; Request ID: ([0-9a-f-]{36}); Proxy: null\)$")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop(delete, *missing_codes):
    """Wrap ``delete`` so only the named not-found codes are swallowed."""

    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _refused(send):
    """The (code, message) AWS answered; acceptance of the query is itself a failure."""
    try:
        reply = send()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the malformed query was accepted: {reply!r}")


def _arity_message(kind, span, message):
    """Exact text for a ``kind`` ("Few"/"Many") arity refusal at ``span``; only the request id is read back."""
    tail = _TAIL.search(message or "")
    rid = tail.group(1) if tail else "-"
    return (
        f"Too {kind} Arguments ({span}) (Service: AWSLogs; Status Code: 400; "
        f"Error Code: MalformedQueryException; Request ID: {rid}; Proxy: null)"
    )


def _queries_on(logs, group):
    out, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        out.extend(page["queries"])
        token = page.get("nextToken")
        if not token:
            return out


def _ids_matching(logs, group, bounds, text, deadline):
    qid = logs.start_query(
        logGroupName=group, startTime=bounds[0], endTime=bounds[1], queryString=text
    )["queryId"]
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] not in ("Scheduled", "Running"):
            assert got["status"] == "Complete", f"{text!r} finished as {got['status']!r}"
            return sorted(
                f["value"] for row in got["results"] for f in row if f["field"] == "eid"
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"{text!r} had not finished by the deadline: {got['status']!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ispresent takes exactly one field: none is "Too Few Arguments", two is "Too Many Arguments",
    both MalformedQueryException with no query run, and ispresent(f) keeps only events carrying f.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ispresent-arity-")
    stream = ctx.unique_name("st-")
    run_id = ctx.unique_name("r")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda name=group: logs.delete_log_group(logGroupName=name),
                         "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    t0 = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": t0, "message": json.dumps({"run": run_id, "eid": "with", "opt": 1})},
            {"timestamp": t0 + 1, "message": json.dumps({"run": run_id, "eid": "without"})},
        ],
    )
    bounds = (t0 // 1000 - 600, t0 // 1000 + 60)

    for text, kind, span in _REFUSALS:
        code, message = _refused(
            lambda q=text: logs.start_query(
                logGroupName=group, startTime=bounds[0], endTime=bounds[1], queryString=q
            )
        )
        assert code == "MalformedQueryException", f"{text!r} was refused with {code!r}: {message!r}"
        assert message == _arity_message(kind, span, message), f"{text!r} refusal text was {message!r}"
        assert _TAIL.search(message), f"{text!r} refusal has no request id of the usual shape: {message!r}"
    registered = _queries_on(logs, group)
    assert registered == [], f"a refused query was registered on the group: {registered!r}"

    # The legal neighbour: one field name.
    text = f'filter run = "{run_id}" and ispresent(opt) | fields eid'
    deadline = time.monotonic() + max(20.0, min(180.0, _time_left(ctx) - 40.0))
    everything = f'filter run = "{run_id}" | fields eid'
    seen = []
    for _ in range(8):
        seen = _ids_matching(logs, group, bounds, everything, deadline)
        if len(seen) == 2 or time.monotonic() > deadline:
            break
        time.sleep(2.0)  # both events may not be searchable yet
    assert seen == ["with", "without"], f"both events should be searchable, got {seen!r}"
    kept = _ids_matching(logs, group, bounds, text, deadline)
    assert kept == ["with"], f"ispresent(opt) should keep only the event carrying opt, got {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

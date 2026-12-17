"""insights-unnest-of-two-source-lists-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unnest-of-two-source-lists-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# Before parsing, the service wraps the query in a source clause of this many characters plus
# the log group's name, so a reported position is offset by both.
_SOURCE_CLAUSE_CHARS = 50
_DOC = "fields jsonParse(@message) as sale"
_BOTH = f"{_DOC} | unnest sale.lines, sale.coupons into entry"
_CHAINED = f"{_DOC} | unnest sale.lines into line | unnest sale.coupons into coupon" \
           " | display ref, line.sku, coupon"
_ORDERS = {
    "o-1": (["kettle", "mug"], ["WELCOME", "BULK"]),
    "o-2": (["teapot"], ["SPRING"]),
}


def _delete_unless_gone(undo):
    """Cleanup that runs ``undo`` and tolerates only the log group already being gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _refusal(call) -> tuple[str, str, str]:
    """(code, message, the request id its envelope names) of the refused ``call``.

    An accepted call fails the check.
    """
    try:
        accepted = call()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        named = re.search(r"; Request ID: ([0-9a-f-]{36}); Proxy: null\)$", message)
        return (exc.response["Error"].get("Code", ""), message,
                named.group(1) if named else "<none named>")
    raise AssertionError(f"StartQuery was expected to refuse the query but returned {accepted!r}")


def _complete_rows(logs, group: str, window: tuple[int, int], text: str) -> list[dict]:
    """The rows of ``text`` over ``window`` once the query is Complete, @ptr dropped."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    give_up = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"}
                    for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), (
            f"{text!r} finished as {res['status']!r} instead of Complete"
        )
        assert time.monotonic() < give_up, f"{text!r} was still {res['status']!r} after 120 s"
        time.sleep(1)


def _await_indexed(logs, group: str, window: tuple[int, int], total: int) -> None:
    """Insights indexes asynchronously: re-count until every seeded event is visible."""
    last = None
    for _ in range(25):
        last = _complete_rows(logs, group, window, "stats count(*) as seen")
        if last == [{"seen": str(total)}]:
            return
        time.sleep(2)
    raise AssertionError(f"Insights never counted all {total} seeded events; last count {last!r}")


def _texts_started(logs, group: str) -> list[str]:
    """Query strings the service holds as started against ``group``."""
    held, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        held.extend(q.get("queryString", "") for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return held


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`unnest` flattens one list: naming two lists before `into` is refused at the comma, and no
    query starts, while two chained `unnest` commands give every pairing of the two lists.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unnest.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-unnest2-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_unless_gone(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="checkout")

    base_ms = int(time.time() * 1000) - 15_000
    logs.put_log_events(
        logGroupName=group,
        logStreamName="checkout",
        logEvents=[
            {"timestamp": base_ms + i * 50,
             "message": json.dumps({"ref": ref, "lines": [{"sku": s} for s in skus],
                                    "coupons": coupons})}
            for i, (ref, (skus, coupons)) in enumerate(_ORDERS.items())
        ],
    )
    window = (base_ms // 1000 - 300, base_ms // 1000 + 600)
    _await_indexed(logs, group, window, len(_ORDERS))

    # Legal neighbour: one list per unnest, chained, pairs every line with every coupon.
    rows = _complete_rows(logs, group, window, _CHAINED)
    got = sorted((r.get("ref"), r.get("line.sku"), r.get("coupon")) for r in rows)
    want = sorted((ref, s, c) for ref, (skus, coupons) in _ORDERS.items()
                  for s in skus for c in coupons)
    assert got == want, f"chained unnest gave (ref, sku, coupon) rows {got!r}, expected {want!r}"

    code, message, request_id = _refusal(
        lambda: logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                                 queryString=_BOTH)
    )
    at = _SOURCE_CLAUSE_CHARS + len(group) + _BOTH.index(",")
    expected = (f"unexpected symbol found , at line 1 and position {at} (Service: AWSLogs; "
                f"Status Code: 400; Error Code: MalformedQueryException; Request ID: {request_id}; "
                "Proxy: null)")
    assert (code, message) == ("MalformedQueryException", expected), (
        f"unnest of two lists answered {code!r} {message!r}, expected MalformedQueryException "
        f"{expected!r}"
    )

    started = _texts_started(logs, group)
    assert any(t.endswith(_CHAINED) for t in started), (
        f"the accepted chained query is not among the started queries {started!r}"
    )
    assert not any(t.endswith(_BOTH) for t in started), (
        f"the refused two-list query was started anyway: {started!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

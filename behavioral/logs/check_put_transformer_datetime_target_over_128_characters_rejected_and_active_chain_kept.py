"""put-transformer-datetime-target-over-128-characters-rejected-and-active-chain-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-transformer-datetime-target-over-128-characters-rejected-and-active-chain-kept"
GROUP = "transformers"
SERVICES = ["logs"]

_KEPT = "k" * 128
_REFUSED = "r" * 129
_RAW = "2023-12-31 23:15:00"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _chain(target, fmt):
    return [
        {"parseJSON": {}},
        {"dateTimeConverter": {
            "source": "stamp",
            "target": target,
            "matchPatterns": ["yyyy-MM-dd HH:mm:ss"],
            "targetFormat": fmt,
        }},
    ]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {result!r}")


def _poll(ctx, probe, done, what, *, step_s=2.0):
    deadline = time.monotonic() + max(20.0, _time_left(ctx) - 60.0)
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold; last read {last!r}")
        time.sleep(step_s)


def _insights_rows(ctx, logs, group, marker):
    """Rows for one marker, with the kept and the refused target keys requested by name."""
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group,
        startTime=now - 600,
        endTime=now + 300,
        queryString=f'fields marker, `{_KEPT}`, `{_REFUSED}` | filter marker = "{marker}" | limit 5',
    )["queryId"]
    res = _poll(
        ctx,
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
        f"query {qid} finishing",
        step_s=1.0,
    )
    assert res["status"] == "Complete", f"Insights query ended {res['status']!r}"
    return [{f["field"]: f["value"] for f in row} for row in res["results"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutTransformer refuses a dateTimeConverter target of 129 characters, and the transformer
    already active (a 128-character target) keeps converting newly ingested events unchanged.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DateTimeConverter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-dtc129-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "dtc129"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="s")

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_chain(_KEPT, "yyyy/MM/dd"))
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    _poll(
        ctx,
        lambda: logs.get_transformer(logGroupIdentifier=group).get("transformerConfig", []),
        lambda cfg: len(cfg) == 2,
        "GetTransformer returning the accepted chain",
    )

    got = _refusal(lambda: logs.put_transformer(
        logGroupIdentifier=group, transformerConfig=_chain(_REFUSED, "HH:mm")))
    assert got == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'transformerConfig.2.member.dateTimeConverter.target' "
        "failed to satisfy constraint: Member must have length less than or equal to 128",
    ), f"a 129-character target answered {got!r}"

    kept = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"][1]["dateTimeConverter"]
    assert (kept["target"], kept.get("targetFormat")) == (_KEPT, "yyyy/MM/dd"), (
        f"after the refusal the stored converter is {kept!r}"
    )

    # Events ingested before the transformer is active stay raw, so send fresh ones until one converts.
    converted = None
    for rnd in range(6):
        marker = ctx.unique_name("m-")
        resp = logs.put_log_events(
            logGroupName=group,
            logStreamName="s",
            logEvents=[{"timestamp": int(time.time() * 1000),
                        "message": json.dumps({"marker": marker, "stamp": _RAW})}],
        )
        assert not resp.get("rejectedLogEventsInfo"), f"event was rejected: {resp!r}"
        rows = _poll(ctx, lambda m=marker: _insights_rows(ctx, logs, group, m), bool,
                     f"event {marker} visible to Logs Insights", step_s=3.0)
        row = rows[0]
        assert _REFUSED not in row, f"the refused target key appeared on an event: {row!r}"
        if _KEPT in row:
            converted = row
            break
        if _time_left(ctx) < 90.0:
            break
        time.sleep(min(2.0 * 2 ** rnd, 16.0))  # back off between fresh ingests
    assert converted is not None, f"no ingested event carried the kept target key; last row {row!r}"
    assert converted[_KEPT] == "2023/12/31", (
        f"the kept converter wrote {converted[_KEPT]!r}, expected '2023/12/31'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

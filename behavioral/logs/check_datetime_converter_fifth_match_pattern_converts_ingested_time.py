"""datetime-converter-fifth-match-pattern-converts-ingested-time."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "datetime-converter-fifth-match-pattern-converts-ingested-time"
GROUP = "transformers"
SERVICES = ["logs"]

_PATTERNS = [
    "yyyy-MM-dd HH:mm:ss",
    "dd.MM.yyyy HH:mm",
    "yyyyMMdd'T'HHmmss",
    "MM-dd-yyyy HH:mm",
    "yyyy/MM/dd HH:mm:ss",
]
# Each input matches exactly one pattern; all name the same instant.
_INPUTS = {"first": "2022-07-04 18:05:09", "fifth": "2022/07/04 18:05:09"}
_WANT = "2022-07-04T18:05:09.000Z"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, probe, done, what, *, step_s=2.0):
    deadline = time.monotonic() + max(20.0, _time_left(ctx) - 60.0)
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold; last read {last!r}")
        time.sleep(step_s)


def _rows(ctx, logs, group, labels):
    """Insights rows for the given labels, with the converted field requested by name."""
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group,
        startTime=now - 600,
        endTime=now + 300,
        queryString="fields label, raw, converted | filter label in [%s] | limit 10"
        % ", ".join(f'"{x}"' for x in sorted(labels)),
    )["queryId"]
    res = _until(
        ctx,
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
        f"query {qid} finishing",
        step_s=1.0,
    )
    assert res["status"] == "Complete", f"Insights query ended {res['status']!r}"
    rows = [{f["field"]: f["value"] for f in row} for row in res["results"]]
    return {r.get("label"): r for r in rows}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dateTimeConverter with the maximum of five match patterns converts an ingested value that
    only its fifth pattern matches, exactly as it converts one matched by its first pattern.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DateTimeConverter.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-dtc5p-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "dtc5p"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="s")

    chain = [
        {"parseJSON": {}},
        {"dateTimeConverter": {"source": "raw", "target": "converted", "matchPatterns": _PATTERNS}},
    ]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=chain)
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    stored = _until(
        ctx,
        lambda: logs.get_transformer(logGroupIdentifier=group).get("transformerConfig", []),
        lambda cfg: len(cfg) == 2,
        "GetTransformer returning the chain",
    )
    assert stored[1]["dateTimeConverter"]["matchPatterns"] == _PATTERNS, (
        f"stored patterns are {stored[1]['dateTimeConverter']['matchPatterns']!r}"
    )

    # Events ingested before the transformer is active stay raw, so send fresh ones until both convert.
    done = None
    for rnd in range(6):
        labels = {f"{k}-{ctx.unique_name('r')}": v for k, v in _INPUTS.items()}
        t0 = int(time.time() * 1000)
        resp = logs.put_log_events(
            logGroupName=group,
            logStreamName="s",
            logEvents=[{"timestamp": t0 + i, "message": json.dumps({"label": lab, "raw": raw})}
                       for i, (lab, raw) in enumerate(labels.items())],
        )
        assert not resp.get("rejectedLogEventsInfo"), f"events were rejected: {resp!r}"
        rows = _until(ctx, lambda ls=tuple(labels): _rows(ctx, logs, group, ls),
                      lambda got, ls=set(labels): ls <= set(got),
                      "both events visible to Logs Insights", step_s=3.0)
        for lab, raw in labels.items():
            assert rows[lab].get("raw") == raw, f"event {lab}: source field is {rows[lab]!r}"
        if all("converted" in rows[lab] for lab in labels):
            done = rows
            break
        if _time_left(ctx) < 90.0:
            break
        time.sleep(min(2.0 * 2 ** rnd, 16.0))  # back off between fresh ingests
    assert done is not None, f"the pair never carried a converted field; last rows {rows!r}"
    got = {lab.split("-")[0]: done[lab]["converted"] for lab in labels}
    assert got == {"first": _WANT, "fifth": _WANT}, f"converted values were {got!r}, expected {_WANT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

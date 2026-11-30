"""grok-data-sixth-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-data-sixth-pattern-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

DATA_LIMIT = 5


def _data_processors(n: int) -> list[dict]:
    return [{"grok": {"match": " ".join(f"%{{DATA:d{j}}}" for j in range(1, n + 1))}}]


def _expect_error(op) -> tuple[str, str]:
    """Code and message of the ClientError ``op`` raises; succeeding is itself a failure."""
    try:
        reply = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been refused, but returned {reply!r}")


def _log_group_teardown(logs, name: str):
    def drop() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _insights_fields(logs, group: str, keys: list[str], at_s: int) -> dict:
    """A Logs Insights row with every key of ``keys``, retried until the event is indexed."""
    for n in range(6):
        handle = logs.start_query(
            logGroupNames=[group], startTime=at_s - 120, endTime=at_s + 600,
            queryString="fields " + ", ".join(keys),
        )["queryId"]
        for _ in range(8):
            out = logs.get_query_results(queryId=handle)
            if out["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert out["status"] == "Complete", f"Insights query status {out['status']!r}"
        for line in out["results"]:
            row = {cell["field"]: cell["value"] for cell in line}
            if all(k in row for k in keys):
                return row
        # Insights indexes a new event a few seconds after ingestion.
        time.sleep(min(5 * (n + 1), 20))
    raise AssertionError(f"Insights returned no row holding {keys!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """DATA may appear at most 5 times in one grok match: a sixth is refused and changes nothing,
    and five non-greedy DATA captures take one word each, the last keeping the remainder.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-data-")
    stream = "words"
    seed = group.rsplit("-", 1)[-1]

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_log_group_teardown(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    allowed = _data_processors(DATA_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=allowed)
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == allowed, f"the five-DATA transformer read back as {held!r}"

    too_many = _data_processors(DATA_LIMIT + 1)
    expected = ("InvalidParameterException",
                "Pattern 'DATA' is used more than the allowed limit of 5 times")
    outcome = _expect_error(
        lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=too_many))
    assert outcome == expected, f"PutTransformer with six DATA patterns returned {outcome!r}"

    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == allowed, f"the refused update left the transformer as {held!r}"

    words = [f"w{j}x{seed}" for j in range(1, DATA_LIMIT + 3)]
    outcome = _expect_error(lambda: logs.test_transformer(
        transformerConfig=too_many, logEventMessages=[" ".join(words)]))
    assert outcome == expected, f"TestTransformer with six DATA patterns returned {outcome!r}"

    ts_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": ts_ms, "message": " ".join(words)}],
    )
    keys = [f"d{j}" for j in range(1, DATA_LIMIT + 1)]
    row = _insights_fields(logs, group, keys, ts_ms // 1000)
    got = [row[k] for k in keys]
    want = words[: DATA_LIMIT - 1] + [" ".join(words[DATA_LIMIT - 1:])]
    assert got == want, f"the five DATA captures were {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

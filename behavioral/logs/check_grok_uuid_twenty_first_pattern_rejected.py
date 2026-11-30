"""grok-uuid-twenty-first-pattern-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-uuid-twenty-first-pattern-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

UUID_MAX = 20


def _uuid_grok(total: int) -> list[dict]:
    return [{"grok": {"match": " ".join(f"%{{UUID:u{x}}}" for x in range(1, total + 1))}}]


def _refusal_of(send) -> tuple[str, str]:
    """The (code, message) pair ``send`` is refused with; success raises AssertionError."""
    try:
        response = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected an error response, received {response!r}")


def _group_cleanup(logs, name: str):
    def cleanup() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return cleanup


def _parsed_row(logs, group: str, wanted: list[str], when_s: int) -> dict:
    """Run a Logs Insights fields query, retrying until a row carries every ``wanted`` field."""
    for turn in range(6):
        qid = logs.start_query(
            logGroupNames=[group], startTime=when_s - 120, endTime=when_s + 600,
            queryString="fields " + ", ".join(wanted),
        )["queryId"]
        for _ in range(8):
            state = logs.get_query_results(queryId=qid)
            if state["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert state["status"] == "Complete", f"query status was {state['status']!r}"
        for item in state["results"]:
            row = {v["field"]: v["value"] for v in item}
            if all(w in row for w in wanted):
                return row
        # Allow the ingested event a few seconds to reach the query index.
        time.sleep(min(5 * (turn + 1), 20))
    raise AssertionError(f"Insights produced no row containing {wanted!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok processor holds at most 20 UUID patterns: a 21st is refused by put and test with
    no change to the stored transformer, and 20 UUID captures return each ingested id intact.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-uuid-")
    stream = "ids"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_group_cleanup(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    full = _uuid_grok(UUID_MAX)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=full)
    config = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert config == full, f"the 20-UUID transformer was read back as {config!r}"

    overfull = _uuid_grok(UUID_MAX + 1)
    expected = ("InvalidParameterException", "Grok parser supports a maximum of 20 patterns")
    seen = _refusal_of(
        lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=overfull))
    assert seen == expected, f"PutTransformer with 21 UUID patterns answered {seen!r}"

    config = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert config == full, f"after the refusal the transformer reads {config!r}"

    ids = [str(uuid.uuid4()) for _ in range(UUID_MAX + 1)]
    seen = _refusal_of(lambda: logs.test_transformer(
        transformerConfig=overfull, logEventMessages=[" ".join(ids)]))
    assert seen == expected, f"TestTransformer with 21 UUID patterns answered {seen!r}"

    at_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": at_ms, "message": " ".join(ids[:UUID_MAX])}],
    )
    wanted = [f"u{x}" for x in range(1, UUID_MAX + 1)]
    row = _parsed_row(logs, group, wanted, at_ms // 1000)
    extracted = [row[w] for w in wanted]
    assert extracted == ids[:UUID_MAX], f"Insights extracted {extracted!r}, sent {ids[:UUID_MAX]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

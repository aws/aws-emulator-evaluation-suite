"""grok-syslogprog-twenty-captures-on-ingest-twenty-first-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-syslogprog-twenty-captures-on-ingest-twenty-first-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_LIMIT = 20
_REFUSAL = ("InvalidParameterException", f"Grok parser supports a maximum of {_LIMIT} patterns")
_UNMATCHED = "heartbeat ok"


def _programs(count: int) -> list[tuple[str, str]]:
    """``count`` (program, pid) pairs; each program uses every PROG character class."""
    return [(f"Sched{n}.unit_{n}/run%{n}-b", str(3000 + 7 * n)) for n in range(count)]


def _pattern(count: int) -> str:
    return " ".join(f"%{{SYSLOGPROG:proc{n:02d}}}" for n in range(count))


def _raised(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored(logs, group: str) -> list:
    return logs.get_transformer(logGroupIdentifier=group).get("transformerConfig", [])


def _query(logs, group: str, fields: list[str], start_s: int, end_s: int) -> list[dict]:
    """One Logs Insights query over ``group``; rows as field->value dicts, oldest first."""
    query_id = logs.start_query(
        logGroupNames=[group],
        startTime=start_s,
        endTime=end_s,
        queryString=f"fields @timestamp, @message, {', '.join(fields)} | sort @timestamp asc",
    )["queryId"]
    deadline = time.monotonic() + 120
    while True:
        answer = logs.get_query_results(queryId=query_id)
        if answer["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row} for row in answer["results"]]
        if answer["status"] not in ("Scheduled", "Running"):
            raise AssertionError(f"the Insights query ended {answer['status']!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the Insights query was still {answer['status']!r} after 120 s")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A grok transformer of twenty SYSLOGPROG patterns splits each ingested tag into its own field
    plus ordered program and pid arrays; a twenty-first pattern is refused and the stored
    transformer keeps applying.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-syslogprog-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    at_limit = [{"grok": {"match": _pattern(_LIMIT)}}]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_limit)
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_transformer(logGroupIdentifier=group), "ResourceNotFoundException"
        )
    )
    deadline = time.monotonic() + 60
    while True:
        stored = _stored(logs, group)
        if stored == at_limit or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert stored == at_limit, f"GetTransformer should hold the twenty-pattern grok, got {stored!r}"

    over = [{"grok": {"match": _pattern(_LIMIT + 1)}}]
    got = _raised(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=over))
    assert got == _REFUSAL, f"PutTransformer with 21 SYSLOGPROG: expected {_REFUSAL!r}, got {got!r}"
    stored = _stored(logs, group)
    assert stored == at_limit, (
        f"the refused replacement must leave the twenty-pattern grok stored, got {stored!r}"
    )

    procs = _programs(_LIMIT)
    tagged_line = " ".join(f"{prog}[{pid}]" for prog, pid in procs)
    logs.create_log_stream(logGroupName=group, logStreamName="daemons")
    sent_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="daemons",
        logEvents=[
            {"timestamp": sent_ms, "message": tagged_line},
            {"timestamp": sent_ms + 1, "message": _UNMATCHED},
        ],
    )

    fields = (
        [f"proc{n:02d}" for n in range(_LIMIT)]
        + [f"program.{n}" for n in range(_LIMIT)]
        + [f"pid.{n}" for n in range(_LIMIT)]
    )
    start_s, end_s = sent_ms // 1000 - 60, sent_ms // 1000 + 300
    # Ingested events reach Insights after a short indexing delay; requery with backoff.
    pause = 2.0
    for _ in range(10):
        rows = _query(logs, group, fields, start_s, end_s)
        if len(rows) == 2:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    else:
        raise AssertionError(f"Insights returned {len(rows)} of the 2 ingested events: {rows!r}")

    parsed, plain = rows
    assert parsed.get("@message") == tagged_line and plain.get("@message") == _UNMATCHED, (
        f"the stored messages should be the originals, got {parsed.get('@message')!r} and "
        f"{plain.get('@message')!r}"
    )
    expected = {}
    for n, (prog, pid) in enumerate(procs):
        expected[f"proc{n:02d}"] = f"{prog}[{pid}]"
        expected[f"program.{n}"] = prog
        expected[f"pid.{n}"] = pid
    captured = {f: parsed.get(f) for f in fields}
    assert captured == expected, f"SYSLOGPROG captures should be {expected!r}, got {captured!r}"
    leaked = sorted(f for f in fields if f in plain)
    assert leaked == [], f"a line with no program tag should carry no captures, got {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

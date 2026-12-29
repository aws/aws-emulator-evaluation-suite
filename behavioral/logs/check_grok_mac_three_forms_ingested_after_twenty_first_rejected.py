"""grok-mac-three-forms-ingested-after-twenty-first-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-mac-three-forms-ingested-after-twenty-first-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

MAC_LIMIT = 20


def _mac_match(count: int) -> list[dict]:
    """One grok processor whose match is ``count`` MAC captures named card01..cardNN."""
    names = " ".join(f"%{{MAC:card{n:02d}}}" for n in range(1, count + 1))
    return [{"grok": {"match": names}}]


def _addresses(count: int) -> list[str]:
    """Locally administered addresses cycling through the dotted, hyphen and colon spellings."""
    spelled = []
    for n in range(1, count + 1):
        hi, lo = f"{n:02x}", f"{(n * 13) % 256:02x}"
        if n % 3 == 0:
            spelled.append(f"0a00.27{hi}.{lo}9e")
        elif n % 3 == 1:
            spelled.append(f"0A-00-27-{hi.upper()}-{lo.upper()}-9E")
        else:
            spelled.append(f"0a:00:27:{hi}:{lo}:9e")
    return spelled


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {reply!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _insights_row(ctx, logs, group: str, fields: list[str], at_s: int) -> dict:
    """The first Insights row holding every one of ``fields``, asked again while indexing lags."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    query = "fields " + ", ".join(fields)
    pause = 2.0
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=at_s - 300,
                               endTime=at_s + 300, queryString=query)["queryId"]
        answer = logs.get_query_results(queryId=qid)
        while answer["status"] in ("Scheduled", "Running", "Unknown"):
            assert time.monotonic() < deadline, (
                f"the Insights query was still {answer['status']!r} at the deadline")
            time.sleep(2)
            answer = logs.get_query_results(queryId=qid)
        assert answer["status"] == "Complete", f"the Insights query ended {answer['status']!r}"
        for result in answer["results"]:
            row = {cell["field"]: cell["value"] for cell in result}
            if all(f in row for f in fields):
                return row
        if time.monotonic() > deadline:
            break
        # A just-written event reaches the Insights index after a short delay.
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"no Insights row carried all of {fields!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "concern:representation", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok match holds at most twenty MAC captures: a twenty-first is refused with
    InvalidParameterException and the stored twenty-capture transformer still splits an
    ingested line of dotted, hyphen and colon MAC addresses into one field each.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-grok-mac-")
    stream = "nics"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    at_limit = _mac_match(MAC_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_limit)
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == at_limit, f"the twenty-MAC transformer reads back as {stored!r}"

    over_limit = _mac_match(MAC_LIMIT + 1)
    expected = ("InvalidParameterException",
                f"Grok parser supports a maximum of {MAC_LIMIT} patterns")
    seen = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                 transformerConfig=over_limit))
    assert seen == expected, f"PutTransformer with twenty-one MAC captures answered {seen!r}"
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored == at_limit, f"after the refused update the transformer reads {stored!r}"

    macs = _addresses(MAC_LIMIT)
    sent_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": sent_ms, "message": " ".join(macs)}])

    fields = [f"card{n:02d}" for n in range(1, MAC_LIMIT + 1)]
    row = _insights_row(ctx, logs, group, fields, sent_ms // 1000)
    extracted = [row[f] for f in fields]
    assert extracted == macs, f"the ingested line was split into {extracted!r}, sent {macs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

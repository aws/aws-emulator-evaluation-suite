"""grok-username-and-user-alias-twenty-stored-twenty-first-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-username-and-user-alias-twenty-stored-twenty-first-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

NAME_CAP = 20


def _name_grok(count: int) -> list[dict]:
    """Captures n1..nN, odd positions through USERNAME and even ones through its USER alias."""
    parts = [f"%{{{'USERNAME' if i % 2 else 'USER'}:n{i}}}" for i in range(1, count + 1)]
    return [{"grok": {"match": " ".join(parts)}}]


def _logins(count: int) -> list[str]:
    """Names mixing every character class the pattern allows: letters, digits, '.', '_', '-'."""
    return [f"Ops.user_{i:02d}-x" for i in range(1, count + 1)]


def _refused_with(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request succeeded where a refusal was expected: {answer!r}")


def _group_undo(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _query_row(logs, group: str, keys: list[str], at_s: int) -> dict:
    """An Insights row containing all ``keys``, asked again while the new event is indexed."""
    for attempt in range(6):
        qid = logs.start_query(logGroupNames=[group], startTime=at_s - 300, endTime=at_s + 300,
                               queryString="fields " + ", ".join(keys))["queryId"]
        reply = {"status": "Scheduled", "results": []}
        for _ in range(15):
            reply = logs.get_query_results(queryId=qid)
            if reply["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert reply["status"] == "Complete", f"Insights query status {reply['status']!r}"
        for result in reply["results"]:
            row = {c["field"]: c["value"] for c in result}
            if all(k in row for k in keys):
                return row
        # Indexing a just-ingested event takes a few seconds.
        time.sleep(4 * (attempt + 1))
    raise AssertionError(f"no Insights row carried {keys!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Twenty mixed USERNAME and USER captures fill a grok match's 20-pattern total: they are
    stored and extract each name whole on ingest; a twenty-first capture is refused with the
    20-pattern total message and not stored.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("username-cap-")
    stream = "logins"

    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_group_undo(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    names = _logins(NAME_CAP)
    line = " ".join(names)
    want = {f"n{i + 1}": v for i, v in enumerate(names)}

    at_cap = _name_grok(NAME_CAP)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_cap)
    kept = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert kept == at_cap, f"the twenty-name transformer was stored as {kept!r}"

    out = logs.test_transformer(transformerConfig=at_cap, logEventMessages=[line])
    parsed = json.loads(out["transformedLogs"][0]["transformedEventMessage"])
    got = {k: parsed.get(k) for k in want}
    assert got == want, f"TestTransformer extracted {got!r}, expected {want!r}"

    over_cap = _name_grok(NAME_CAP + 1)
    refused = ("InvalidParameterException",
               f"Grok parser supports a maximum of {NAME_CAP} patterns")
    seen = _refused_with(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                      transformerConfig=over_cap))
    assert seen == refused, f"PutTransformer with 21 USERNAME/USER captures answered {seen!r}"
    kept = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert kept == at_cap, f"after the refused update the transformer reads {kept!r}"

    seen = _refused_with(lambda: logs.test_transformer(
        transformerConfig=over_cap, logEventMessages=[line + " Ops.user_21-x"]))
    assert seen == refused, f"TestTransformer with 21 USERNAME/USER captures answered {seen!r}"

    ts_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": ts_ms, "message": line}])
    row = _query_row(logs, group, list(want), ts_ms // 1000)
    ingested = {k: row[k] for k in want}
    assert ingested == want, f"the ingested event carried {ingested!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

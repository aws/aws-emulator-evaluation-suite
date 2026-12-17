"""grok-uriproto-twenty-schemes-stored-twenty-first-rejected."""
from __future__ import annotations

import json
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-uriproto-twenty-schemes-stored-twenty-first-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

URIPROTO_CAP = 20


def _scheme_grok(count: int) -> list[dict]:
    return [{"grok": {"match": " ".join(f"%{{URIPROTO:s{i}}}" for i in range(1, count + 1))}}]


def _schemes(count: int) -> list[str]:
    """Letter-only schemes, every third one carrying a ``+`` suffix as in ``svn+ssh``."""
    out = []
    for i in range(count):
        base = "proto" + string.ascii_lowercase[i]
        out.append(f"{base}+tls" if i % 3 == 0 else base)
    return out


def _rejection(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"accepted where a refusal was expected: {answer!r}")


def _remove_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _insights_cells(logs, group: str, names: list[str], around_s: int) -> dict:
    """Fields of the first Insights result holding all ``names``, retried while indexing lags."""
    for attempt in range(6):
        qid = logs.start_query(logGroupNames=[group], startTime=around_s - 300,
                               endTime=around_s + 300,
                               queryString="fields " + ", ".join(names))["queryId"]
        page = {"status": "Scheduled", "results": []}
        for _ in range(15):
            page = logs.get_query_results(queryId=qid)
            if page["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert page["status"] == "Complete", f"Insights query finished {page['status']!r}"
        for result in page["results"]:
            cells = {c["field"]: c["value"] for c in result}
            if all(n in cells for n in names):
                return cells
        # Insights sees a new event only after a short indexing delay.
        time.sleep(4 * (attempt + 1))
    raise AssertionError(f"Insights never returned a row with {names!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Twenty URIPROTO captures fill a grok match's 20-pattern total: they are stored and capture
    each scheme, plus-suffixed ones whole, from an ingested event; a twenty-first capture is
    refused with the 20-pattern total message and not stored.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("uriproto-cap-")
    stream = "schemes"

    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(_remove_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    schemes = _schemes(URIPROTO_CAP)
    line = " ".join(schemes)
    want = {f"s{i + 1}": s for i, s in enumerate(schemes)}

    full = _scheme_grok(URIPROTO_CAP)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=full)
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == full, f"the twenty-URIPROTO transformer was stored as {held!r}"

    trial = logs.test_transformer(transformerConfig=full, logEventMessages=[line])
    parsed = json.loads(trial["transformedLogs"][0]["transformedEventMessage"])
    got = {k: parsed.get(k) for k in want}
    assert got == want, f"TestTransformer captured the schemes as {got!r}, expected {want!r}"

    overfull = _scheme_grok(URIPROTO_CAP + 1)
    refused = ("InvalidParameterException",
               f"Grok parser supports a maximum of {URIPROTO_CAP} patterns")
    seen = _rejection(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                   transformerConfig=overfull))
    assert seen == refused, f"PutTransformer with 21 URIPROTO captures answered {seen!r}"
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == full, f"after the refused update the transformer reads {held!r}"

    seen = _rejection(lambda: logs.test_transformer(
        transformerConfig=overfull, logEventMessages=[line + " protoz"]))
    assert seen == refused, f"TestTransformer with 21 URIPROTO captures answered {seen!r}"

    ts_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": ts_ms, "message": line}])
    cells = _insights_cells(logs, group, list(want), ts_ms // 1000)
    stored = {k: cells[k] for k in want}
    assert stored == want, f"the ingested event carried {stored!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

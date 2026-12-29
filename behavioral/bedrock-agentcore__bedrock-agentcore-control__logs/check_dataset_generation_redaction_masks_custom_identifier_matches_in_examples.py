"""dataset-generation-redaction-masks-custom-identifier-matches-in-examples."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-generation-redaction-masks-custom-identifier-matches-in-examples"
GROUP = "redaction"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "logs"]

_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")
_RULE_NAME = "ticket_ref"
_RULE_REGEX = "TK-[0-9]{6}"
_GENERATION_WAIT_S = 600.0
_DATASET_WAIT_S = 180.0
_QUERYABLE_WAIT_S = 300.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ready, budget_s: float, what: str):
    """Read until ``ready(value)``; raise naming the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drop_generation(agc, dataset_id: str, generation_id: str) -> None:
    """Wait for the generation to finish, since a running one refuses deletion, then delete it."""

    def status():
        try:
            return agc.get_dataset_generation(datasetId=dataset_id, generationId=generation_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    if _wait_for(status, lambda s: s in (*_FINISHED, "GONE"), _GENERATION_WAIT_S,
                 "the generation finishing before its delete") == "GONE":
        return
    _teardown(lambda: agc.delete_dataset_generation(datasetId=dataset_id, generationId=generation_id),
              "ResourceNotFoundException")()


def _agent_turn(service: str, session: str, question: str, answer: str) -> dict:
    """An invoke_agent span in the unified OpenTelemetry form, carrying its prompt and reply."""
    end = time.time_ns()
    return {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent SupportDesk",
        "kind": "INTERNAL",
        "startTimeUnixNano": end - 1_500_000_000,
        "endTimeUnixNano": end,
        "durationNano": 1_500_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "SupportDesk",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": question}])}},
            {"name": "gen_ai.choice", "attributes": {"message": answer, "finish_reason": "end_turn"}},
        ],
    }


def _queryable(logs, group: str, since_s: int, budget_s: float) -> None:
    """Block until a Logs Insights query over ``group`` returns at least one record."""

    def rows():
        try:
            qid = logs.start_query(logGroupNames=[group], startTime=since_s - 300,
                                   endTime=int(time.time()) + 300,
                                   queryString="fields @timestamp | limit 1")["queryId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        res = _wait_for(lambda: logs.get_query_results(queryId=qid),
                        lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                        60.0, "a Logs Insights query finishing")
        return res["results"] if res["status"] == "Complete" else []

    _wait_for(rows, bool, budget_s, "the written span becoming queryable")


def _examples_of(ctl, dataset_id: str, generation_id: str) -> list:
    """Every draft example one generation wrote, paged to the end."""
    out, token = [], None
    while True:
        req = {"datasetId": dataset_id, "filter": {"generationIds": [generation_id]}, "maxResults": 50}
        if token:
            req["nextToken"] = token
        page = ctl.list_dataset_examples(**req)
        out.extend(page["examples"])
        token = page.get("nextToken")
        if not token:
            return out


def _generate(ctx, agc, dataset_id: str, group: str, service: str, redaction, budget_s: float):
    """Start one generation over ``group``, register its delete, and return its finished record."""
    name = ctx.unique_name("sim2real-xsvc-redact-")
    trace_source = {
        "sourceConfig": {"cloudWatchLogs": {"logGroupNamePrefixes": [group], "serviceNames": [service]}},
        "sampling": {"maxScenarios": 3},
    }
    if redaction is not None:
        trace_source["redactionConfiguration"] = redaction
    started = agc.start_dataset_generation(
        datasetId=dataset_id, name=name, scenarioType="FIXED",
        source={"traceGeneration": trace_source}, clientToken=str(uuid.uuid4()),
    )
    gen_id = started["generationId"]
    ctx.on_cleanup(lambda g=gen_id: _drop_generation(agc, dataset_id, g))
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", gen_id), (
        f"generationId {gen_id!r} is not the generation name plus a 10-character suffix"
    )
    done = _wait_for(lambda: agc.get_dataset_generation(datasetId=dataset_id, generationId=gen_id),
                     lambda g: g["status"] in _FINISHED, budget_s, "the generation finishing")
    assert done["status"] == "COMPLETED", (
        f"the generation ended {done['status']!r}: {done.get('failureReason')!r} {done.get('errorDetails')!r}"
    )
    return gen_id, done


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A generation with a custom data identifier writes examples whose every regex match in the traced
    session is replaced by '*' of the same length and counts the findings, while a twin generation
    over the same log group without redaction keeps the values.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/dataset-generation-redaction.html
    """
    agc = ctx.client("bedrock-agentcore")
    ctl = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    budget = max(120.0, left - 2 * _GENERATION_WAIT_S)

    ticket = f"TK-{secrets.randbelow(900000) + 100000}"
    question = f"Can you tell me the status of support ticket {ticket} please?"
    answer = f"Ticket {ticket} was resolved this morning and the fix is deployed."
    masked = "*" * len(ticket)

    group = ctx.unique_name("/sim2real/xsvc-agc-redact-")
    service = ctx.unique_name("sim2real-xsvc-desk-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="otel-spans")
    since_s = int(time.time())
    span = _agent_turn(service, f"sim2real-{uuid.uuid4().hex}", question, answer)
    logs.put_log_events(logGroupName=group, logStreamName="otel-spans",
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": json.dumps(span)}])

    created = ctl.create_dataset(
        datasetName=ctx.unique_name("sim2real_xsvc_redact_").replace("-", "_"),
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1", tags={"sim2real": CHECK},
        clientToken=str(uuid.uuid4()),
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(_teardown(lambda: ctl.delete_dataset(datasetId=dataset_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,110}", dataset_id), f"datasetId {dataset_id!r} is malformed"
    ds = _wait_for(lambda: ctl.get_dataset(datasetId=dataset_id),
                   lambda d: d["status"] in ("ACTIVE", "CREATE_FAILED"), min(_DATASET_WAIT_S, budget), "the dataset activating")
    assert ds["status"] == "ACTIVE", f"the dataset ended {ds['status']!r}, not ACTIVE"
    _queryable(logs, group, since_s, min(_QUERYABLE_WAIT_S, budget))

    rule = {"identifiers": [], "customDataIdentifiers": [{"name": _RULE_NAME, "regex": _RULE_REGEX}]}
    red_id, red = _generate(ctx, agc, dataset_id, group, service, rule, min(_GENERATION_WAIT_S, budget))
    summary = red.get("redactionSummary")
    assert summary is not None and summary.get("scenariosScanned") == 1, (
        f"the redacting generation reported redactionSummary {summary!r}, expected one scanned scenario"
    )
    red_examples = _wait_for(lambda: _examples_of(ctl, dataset_id, red_id), bool, 60.0,
                              "the generation's examples being listed")
    red_text = json.dumps(red_examples)
    assert len(red_examples) == 1, f"the redacting generation wrote {len(red_examples)} example(s), expected 1"
    assert ticket not in red_text, f"the redacted example still holds the ticket value: {red_examples!r}"
    want_q = question.replace(ticket, masked)
    assert json.dumps(want_q)[1:-1] in red_text, (
        f"the redacted example does not carry the prompt masked to {want_q!r}: {red_examples!r}"
    )
    counts = summary.get("findingCounts", {})
    masks = red_text.count(masked)
    assert counts == {_RULE_NAME: masks}, (
        f"findingCounts was {counts!r}, expected {masks} finding(s) under {_RULE_NAME!r}, one per mask written"
    )

    plain_id, plain = _generate(ctx, agc, dataset_id, group, service, None, min(_GENERATION_WAIT_S, budget))
    assert not plain.get("redactionSummary"), (
        f"a generation without redaction reported redactionSummary {plain.get('redactionSummary')!r}"
    )
    plain_examples = _wait_for(lambda: _examples_of(ctl, dataset_id, plain_id), bool, 60.0,
                                "the generation's examples being listed")
    plain_text = json.dumps(plain_examples)
    assert len(plain_examples) == 1 and json.dumps(question)[1:-1] in plain_text, (
        f"the unredacted twin does not carry the traced prompt verbatim: {plain_examples!r}"
    )
    assert masked not in plain_text and plain_text.count(ticket) == masks, (
        f"the unredacted twin holds {plain_text.count(ticket)} ticket value(s), not the {masks} the"
        f" redacted example masked: {plain_examples!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

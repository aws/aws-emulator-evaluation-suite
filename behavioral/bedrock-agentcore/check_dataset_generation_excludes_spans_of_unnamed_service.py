"""dataset-generation-excludes-spans-of-unnamed-service."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-generation-excludes-spans-of-unnamed-service"
GROUP = "state-machine"
SERVICES = ["bedrock-agentcore"]

_KEPT_PROMPT = "Which platform does the evening train to the coast leave from?"
_KEPT_REPLY = "The evening coastal train leaves from platform four."
_LEFT_PROMPT = "How many loyalty points do I need for a free coffee?"
_LEFT_REPLY = "A free coffee takes one hundred and fifty points."
_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, limit_s: float, label: str):
    """Repeat ``read()`` until ``ok`` accepts its value, for at most ``limit_s`` seconds."""
    end = time.monotonic() + limit_s
    gap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"gave up after {limit_s:.0f}s waiting for {label}; last value {value!r}")
        time.sleep(gap)
        gap = min(2.0, gap * 1.5)


def _agent_span(service: str, agent: str, prompt: str, reply: str) -> str:
    """One finished invoke_agent span of ``service`` carrying a user prompt and the agent's reply."""
    finish = time.time_ns()
    return json.dumps({
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": f"invoke_agent {agent}",
        "kind": "INTERNAL",
        "startTimeUnixNano": finish - 3_000_000_000,
        "endTimeUnixNano": finish,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": f"sim2real-{uuid.uuid4().hex}",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": agent,
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": prompt}])}},
            {"name": "gen_ai.choice", "attributes": {"message": reply, "finish_reason": "end_turn"}},
        ],
    })


def _queryable_rows(logs, group: str, since_s: int, limit_s: float) -> int:
    """Rows a Logs Insights query over ``group`` returns, once its query finishes."""
    try:
        query = logs.start_query(
            logGroupNames=[group], startTime=since_s - 300, endTime=int(time.time()) + 300,
            queryString="fields @message | limit 10",
        )["queryId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0
        raise
    answer = _until(lambda: logs.get_query_results(queryId=query),
                    lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                    limit_s, "the Logs Insights query to finish")
    return len(answer["results"]) if answer["status"] == "Complete" else 0


def _examples_of(ctl, dataset_id: str, generation_id: str) -> list:
    """Every draft example the dataset attributes to ``generation_id``."""
    out, token = [], None
    while True:
        args = {"datasetId": dataset_id, "filter": {"generationIds": [generation_id]}, "maxResults": 50}
        if token:
            args["nextToken"] = token
        page = ctl.list_dataset_examples(**args)
        out.extend(page["examples"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:negative-delivery", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A generation whose source names one service reads only that service's spans: from a log
    group holding one traced session of each of two services, it matches one session and writes
    one example carrying the named service's prompt and nothing of the other service's session."""
    agc = ctx.client("bedrock-agentcore")
    ctl = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    room = max(120.0, ctx.time_left() - 90)

    group = ctx.unique_name("/sim2real/behav-agc-two-services-")
    named = ctx.unique_name("sim2real-rail-")
    other = ctx.unique_name("sim2real-cafe-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="agents")
    since = int(time.time())
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="agents",
        logEvents=[
            {"timestamp": now_ms, "message": _agent_span(named, "RailGuide", _KEPT_PROMPT, _KEPT_REPLY)},
            {"timestamp": now_ms, "message": _agent_span(other, "CafeRewards", _LEFT_PROMPT, _LEFT_REPLY)},
        ],
    )

    created = ctl.create_dataset(
        datasetName=ctx.unique_name("sim2real_behav_twosvc_").replace("-", "_"),
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK}, clientToken=str(uuid.uuid4()),
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(_teardown(lambda: ctl.delete_dataset(datasetId=dataset_id), "ResourceNotFoundException"))
    settled = _until(lambda: ctl.get_dataset(datasetId=dataset_id),
                     lambda d: d["status"] in ("ACTIVE", "CREATE_FAILED"), min(180.0, room),
                     "the dataset to leave CREATING")
    assert settled["status"] == "ACTIVE", f"the dataset settled as {settled['status']!r}, not ACTIVE"

    # Both sessions are in the group before the generation reads it.
    _until(lambda: _queryable_rows(logs, group, since, min(60.0, room)), lambda n: n == 2,
           min(300.0, room / 3), "both spans to be queryable")

    gen_name = ctx.unique_name("sim2real-onesvc-")
    gen_id = agc.start_dataset_generation(
        datasetId=dataset_id, name=gen_name, scenarioType="FIXED",
        source={"traceGeneration": {
            "sourceConfig": {"cloudWatchLogs": {"logGroupNamePrefixes": [group], "serviceNames": [named]}},
            "sampling": {"maxScenarios": 5},
        }},
        clientToken=str(uuid.uuid4()),
    )["generationId"]
    ctx.on_cleanup(_teardown(lambda: agc.delete_dataset_generation(datasetId=dataset_id, generationId=gen_id),
                             "ResourceNotFoundException"))
    ended = _until(lambda: agc.get_dataset_generation(datasetId=dataset_id, generationId=gen_id),
                   lambda g: g["status"] in _ENDED, min(900.0, room / 2), "the generation to end")
    assert ended["status"] == "COMPLETED", (
        f"the generation ended {ended['status']!r}: {ended.get('failureReason')!r}"
    )
    counts = ended["generationResults"]
    assert (counts["sessionsMatched"], counts["examplesWritten"]) == (1, 1), (
        f"naming one of two services matched {counts['sessionsMatched']} session(s) and wrote "
        f"{counts['examplesWritten']} example(s), expected 1 and 1"
    )

    written = json.dumps(_examples_of(ctl, dataset_id, gen_id))
    assert _KEPT_PROMPT in written, "the dataset holds no example carrying the named service's prompt"
    assert _LEFT_PROMPT not in written and _LEFT_REPLY not in written, (
        "the dataset holds an example carrying the session of the service the source did not name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

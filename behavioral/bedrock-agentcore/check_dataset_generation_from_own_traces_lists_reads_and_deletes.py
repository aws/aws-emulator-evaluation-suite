"""dataset-generation-from-own-traces-lists-reads-and-deletes."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-generation-from-own-traces-lists-reads-and-deletes"
GROUP = "state-machine"
SERVICES = ["bedrock-agentcore"]

_GEN_ID = r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$"
_DATASET_ID = r"^[a-zA-Z0-9_-]{1,110}$"
_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")
_NOT_FOUND = ("ResourceNotFoundException", "Dataset generation not found")
_PROMPT = "Will it rain in the harbour district this afternoon?"
_REPLY = "No rain is expected there this afternoon; skies stay clear until evening."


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done(result)``; raises naming the last result when time runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {result!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _span(service_name: str, session_id: str) -> dict:
    """One agent-invocation span with its prompt and reply inline, as unified telemetry writes it."""
    now_ns = time.time_ns()
    return {
        "resource": {"attributes": {"service.name": service_name}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent WeatherHelper",
        "kind": "INTERNAL",
        "startTimeUnixNano": now_ns - 2_000_000_000,
        "endTimeUnixNano": now_ns,
        "durationNano": 2_000_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session_id,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "WeatherHelper",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": _PROMPT}])}},
            {"name": "gen_ai.choice", "attributes": {"message": _REPLY, "finish_reason": "end_turn"}},
        ],
    }


def _insights_sees(logs, group: str, start_s: int, budget_s: float) -> None:
    """Wait until a Logs Insights query over ``group`` returns the span written to it."""

    def attempt():
        try:
            qid = logs.start_query(
                logGroupNames=[group], startTime=start_s - 300, endTime=int(time.time()) + 300,
                queryString="fields @message | limit 5",
            )["queryId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
        result = _poll(lambda: logs.get_query_results(queryId=qid),
                       lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                       min(60.0, budget_s), "the Logs Insights query")
        return result["results"] if result["status"] == "Complete" else []

    _poll(attempt, bool, budget_s, "the span becoming visible to Logs Insights")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A generation started on an active dataset from the caller's own trace log group reaches a
    terminal status, is read back with the source it was started with and listed under its dataset,
    and once deleted is gone from the list, unreadable and no longer deletable."""
    agc = ctx.client("bedrock-agentcore")
    ctl = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    budget = max(120.0, ctx.time_left() - 90)

    group = ctx.unique_name("/sim2real/behav-agc-traces-")
    service_name = ctx.unique_name("sim2real-agent-")
    session_id = f"sim2real-{uuid.uuid4().hex}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    start_s = int(time.time())
    logs.put_log_events(
        logGroupName=group, logStreamName="spans",
        logEvents=[{"timestamp": int(time.time() * 1000), "message": json.dumps(_span(service_name, session_id))}],
    )

    ds_name = ctx.unique_name("sim2real_behav_dsgen_").replace("-", "_")
    created = ctl.create_dataset(
        datasetName=ds_name, schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK}, clientToken=str(uuid.uuid4()),
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(_teardown(lambda: ctl.delete_dataset(datasetId=dataset_id), "ResourceNotFoundException"))
    assert re.match(_DATASET_ID, dataset_id), f"datasetId {dataset_id!r} does not match {_DATASET_ID}"
    active = _poll(lambda: ctl.get_dataset(datasetId=dataset_id),
                   lambda d: d["status"] in ("ACTIVE", "CREATE_FAILED"), min(180.0, budget),
                   "the dataset becoming ACTIVE")
    assert active["status"] == "ACTIVE", f"the dataset ended {active['status']!r}, not ACTIVE"

    _insights_sees(logs, group, start_s, min(300.0, budget / 3))

    gen_name = ctx.unique_name("sim2real-gen-")
    started = agc.start_dataset_generation(
        datasetId=dataset_id, name=gen_name, description="examples from one traced session",
        scenarioType="FIXED",
        source={"traceGeneration": {
            "sourceConfig": {"cloudWatchLogs": {"logGroupNamePrefixes": [group], "serviceNames": [service_name]}},
            "sampling": {"maxScenarios": 5},
        }},
        clientToken=str(uuid.uuid4()),
    )
    gen_id = started["generationId"]
    ctx.on_cleanup(_teardown(lambda: agc.delete_dataset_generation(datasetId=dataset_id, generationId=gen_id),
                             "ResourceNotFoundException"))
    assert re.match(_GEN_ID, gen_id) and gen_id.startswith(f"{gen_name}-"), (
        f"generationId {gen_id!r} is not the generation name followed by a 10-character suffix"
    )
    assert (started["name"], started["datasetId"]) == (gen_name, dataset_id), (
        f"StartDatasetGeneration echoed name/datasetId {started['name']!r}/{started['datasetId']!r}"
    )
    assert started["status"] in ("IN_PROGRESS", "COMPLETED"), f"a new generation started as {started['status']!r}"

    done = _poll(lambda: agc.get_dataset_generation(datasetId=dataset_id, generationId=gen_id),
                 lambda g: g["status"] in _TERMINAL, min(900.0, budget / 2), "the generation finishing")
    assert done["status"] == "COMPLETED", (
        f"the generation ended {done['status']!r}: {done.get('failureReason')!r} {done.get('errorDetails')!r}"
    )
    cwl = done["source"]["traceGeneration"]["sourceConfig"]["cloudWatchLogs"]
    assert (cwl["logGroupNamePrefixes"], cwl["serviceNames"]) == ([group], [service_name]), (
        f"the generation reports a source of {cwl!r}, not the log group and service it was started with"
    )
    assert cwl["startTime"] < cwl["endTime"], f"resolved window {cwl['startTime']!r}..{cwl['endTime']!r}"
    assert (done["name"], done["scenarioType"], done["datasetId"]) == (gen_name, "FIXED", dataset_id), (
        f"GetDatasetGeneration read back {done['name']!r}/{done['scenarioType']!r}/{done['datasetId']!r}"
    )
    assert done["completedAt"] >= done["createdAt"], (
        f"completedAt {done['completedAt']!r} precedes createdAt {done['createdAt']!r}"
    )
    assert done["generationResults"]["examplesWritten"] == 1, (
        f"one traced session wrote {done['generationResults']!r}, not exactly one example"
    )
    made = _generated_examples(ctl, dataset_id, gen_id)
    assert len(made) == 1 and _PROMPT in json.dumps(made[0]), (
        f"the draft holds {made!r} for the generation, not one example carrying the traced prompt"
    )

    listed = _list_generations(agc, dataset_id)
    assert [g["generationId"] for g in listed] == [gen_id], (
        f"ListDatasetGenerations for the dataset returned {[g['generationId'] for g in listed]!r}"
    )
    assert listed[0]["status"] == done["status"], (
        f"the listed status {listed[0]['status']!r} differs from the read status {done['status']!r}"
    )

    deleted = agc.delete_dataset_generation(datasetId=dataset_id, generationId=gen_id)
    assert (deleted["generationId"], deleted["status"]) == (gen_id, "DELETING"), (
        f"DeleteDatasetGeneration answered {deleted['generationId']!r}/{deleted['status']!r}"
    )
    _poll(lambda: _list_generations(agc, dataset_id), lambda gs: gs == [], min(120.0, budget),
          "the deleted generation leaving the list")
    got = _refusal(lambda: agc.get_dataset_generation(datasetId=dataset_id, generationId=gen_id))
    assert got == _NOT_FOUND, f"reading the deleted generation answered {got!r}"
    again = _refusal(lambda: agc.delete_dataset_generation(datasetId=dataset_id, generationId=gen_id))
    assert again == _NOT_FOUND, f"deleting the deleted generation again answered {again!r}"

    kept = _generated_examples(ctl, dataset_id, gen_id)
    assert kept == made, f"deleting the generation changed its draft examples to {kept!r}"
    still = ctl.get_dataset(datasetId=dataset_id)
    assert still["status"] == "ACTIVE", f"deleting the generation left the dataset {still['status']!r}"


def _generated_examples(ctl, dataset_id: str, gen_id: str) -> list:
    """The draft examples a generation added, read through the example filter for that generation."""
    found, token = [], None
    while True:
        kwargs = {"datasetId": dataset_id, "filter": {"generationIds": [gen_id]}, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = ctl.list_dataset_examples(**kwargs)
        found.extend(page["examples"])
        token = page.get("nextToken")
        if not token:
            return found


def _list_generations(agc, dataset_id: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"datasetId": dataset_id, "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = agc.list_dataset_generations(**kwargs)
        found.extend(page["datasetGenerations"])
        token = page.get("nextToken")
        if not token:
            return found


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

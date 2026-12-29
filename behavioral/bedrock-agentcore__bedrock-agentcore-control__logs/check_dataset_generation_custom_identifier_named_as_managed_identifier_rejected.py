"""dataset-generation-custom-identifier-named-as-managed-identifier-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-generation-custom-identifier-named-as-managed-identifier-rejected"
GROUP = "redaction"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "logs"]

_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED")
_MANAGED_NAME = "EMAIL_ADDRESS"
_CUSTOM_NAME = "case_ref"
_CASE_REGEX = "CS-[0-9]{5}"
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


def _start(agc, dataset_id: str, name: str, group: str, service: str, rule_name: str) -> dict:
    """StartDatasetGeneration over ``group`` with one custom data identifier called ``rule_name``."""
    return agc.start_dataset_generation(
        datasetId=dataset_id, name=name, scenarioType="FIXED", clientToken=str(uuid.uuid4()),
        source={"traceGeneration": {
            "sourceConfig": {"cloudWatchLogs": {"logGroupNamePrefixes": [group], "serviceNames": [service]}},
            "sampling": {"maxScenarios": 2},
            "redactionConfiguration": {"customDataIdentifiers": [{"name": rule_name, "regex": _CASE_REGEX}]},
        }},
    )


def _listed(agc, dataset_id: str) -> list:
    """Ids of every generation listed under the dataset, paged to the end."""
    ids, token = [], None
    while True:
        req = {"datasetId": dataset_id, "maxResults": 10}
        if token:
            req["nextToken"] = token
        page = agc.list_dataset_generations(**req)
        ids.extend(g["generationId"] for g in page["datasetGenerations"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom data identifier may not reuse a managed identifier's name: StartDatasetGeneration
    refuses it with ValidationException and starts nothing, while the same request under a free
    name runs over the traced log group and masks the matching value in its example.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/dataset-generation-redaction.html
    """
    agc = ctx.client("bedrock-agentcore")
    ctl = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    budget = max(120.0, left - _GENERATION_WAIT_S)

    case = f"CS-{secrets.randbelow(90000) + 10000}"
    question = f"Has anyone picked up case {case} about my delayed parcel?"
    group = ctx.unique_name("/sim2real/xsvc-agc-rulename-")
    service = ctx.unique_name("sim2real-xsvc-parcel-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="otel-spans")
    since_s = int(time.time())
    span = _agent_turn(service, f"sim2real-{uuid.uuid4().hex}", question, "A courier collected it an hour ago.")
    logs.put_log_events(logGroupName=group, logStreamName="otel-spans",
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": json.dumps(span)}])

    created = ctl.create_dataset(
        datasetName=ctx.unique_name("sim2real_xsvc_rulename_").replace("-", "_"),
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1", tags={"sim2real": CHECK},
        clientToken=str(uuid.uuid4()),
    )
    dataset_id = created["datasetId"]
    ctx.on_cleanup(_teardown(lambda: ctl.delete_dataset(datasetId=dataset_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,110}", dataset_id), f"datasetId {dataset_id!r} is malformed"
    ds = _wait_for(lambda: ctl.get_dataset(datasetId=dataset_id),
                   lambda d: d["status"] in ("ACTIVE", "CREATE_FAILED"), min(_DATASET_WAIT_S, budget),
                   "the dataset activating")
    assert ds["status"] == "ACTIVE", f"the dataset ended {ds['status']!r}, not ACTIVE"
    _queryable(logs, group, since_s, min(_QUERYABLE_WAIT_S, budget))

    refused_name = ctx.unique_name("sim2real-xsvc-badrule-")
    try:
        accepted = _start(agc, dataset_id, refused_name, group, service, _MANAGED_NAME)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda g=accepted["generationId"]: _drop_generation(agc, dataset_id, g))
        raise AssertionError(f"a custom identifier named {_MANAGED_NAME!r} was accepted: {accepted!r}")
    want = ("ValidationException",
            f"customDataIdentifiers['{_MANAGED_NAME}'].name must not match a managed identifier")
    assert got == want, f"the managed-named custom identifier was refused with {got!r}, expected {want!r}"
    assert _listed(agc, dataset_id) == [], "the refused request still left a generation under the dataset"

    good_name = ctx.unique_name("sim2real-xsvc-goodrule-")
    started = _start(agc, dataset_id, good_name, group, service, _CUSTOM_NAME)
    gen_id = started["generationId"]
    ctx.on_cleanup(lambda g=gen_id: _drop_generation(agc, dataset_id, g))
    assert re.fullmatch(rf"{re.escape(good_name)}-[a-zA-Z0-9]{{10}}", gen_id), (
        f"generationId {gen_id!r} is not the generation name plus a 10-character suffix"
    )
    done = _wait_for(lambda: agc.get_dataset_generation(datasetId=dataset_id, generationId=gen_id),
                     lambda g: g["status"] in _FINISHED, min(_GENERATION_WAIT_S, budget), "the generation finishing")
    assert done["status"] == "COMPLETED", (
        f"the control generation ended {done['status']!r}: {done.get('failureReason')!r}"
    )
    listed = _wait_for(lambda: _listed(agc, dataset_id), bool, 60.0, "the control generation being listed")
    assert listed == [gen_id], f"the dataset lists generations {listed!r}, expected only the control"
    text = json.dumps(_wait_for(lambda: _examples_of(ctl, dataset_id, gen_id), bool, 60.0,
                                "the control example being listed"))
    assert case not in text and "*" * len(case) in text, (
        f"the control example does not mask the case value to {'*' * len(case)!r}: {text[:600]!r}"
    )
    counts = done.get("redactionSummary", {}).get("findingCounts")
    assert counts == {_CUSTOM_NAME: text.count("*" * len(case))}, (
        f"the control generation reported findingCounts {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

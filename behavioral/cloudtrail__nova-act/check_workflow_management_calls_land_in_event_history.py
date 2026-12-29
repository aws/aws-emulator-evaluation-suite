"""workflow-management-calls-land-in-event-history."""
from __future__ import annotations

import datetime
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workflow-management-calls-land-in-event-history"
GROUP = "audit"
SERVICES = ["cloudtrail", "nova-act"]

# Nova Act is served from us-east-1 only, so its events land in that Region's event history.
_NOVA_REGION = "us-east-1"
_SOURCE = "nova-act.amazonaws.com"
# Event history documents delivery within about 15 minutes of a call, not as a bound.
_HISTORY_BUDGET_S = 1200.0
_NOT_FOUND = ("ResourceNotFoundException", "Workflow definition not found")
# Run and session ids are UUID strings in the service model.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Event history holds management events only; reads go on this long after the wanted records
# arrive, so a data event delivered later than them would still be seen.
_SETTLE_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token() -> str:
    return uuid.uuid4().hex + uuid.uuid4().hex


def _model(nova) -> tuple:
    """A model alias that version 1 clients may run, with that version."""
    listed = nova.list_models(clientCompatibilityVersion=1)
    aliases = sorted(a["aliasName"] for a in listed.get("modelAliases", []) if a.get("aliasName"))
    assert aliases, f"ListModels offered no model alias to a version 1 client: {listed!r}"
    return ("nova-act-latest" if "nova-act-latest" in aliases else aliases[0]), 1


def _rid(resp) -> str:
    return resp["ResponseMetadata"]["RequestId"]


def _history(ct, since, records: dict) -> None:
    """Read every event-history record from the event source since ``since`` into ``records``."""
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
        StartTime=since,
    )
    try:
        for page in pages:
            for event in page.get("Events", []):
                rec = json.loads(event["CloudTrailEvent"])
                if rec.get("requestID"):
                    records[rec["requestID"]] = rec
    except ClientError as exc:
        # LookupEvents allows two reads a second per Region; a throttled read sees nothing new.
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Definition writes and reads and run, session and act reads reach event history from
    nova-act.amazonaws.com as management events with their read-only flags, a Get of the deleted
    definition with its ResourceNotFoundException, while the CreateSession data event stays out."""
    nova = ctx.client("nova-act", region=_NOVA_REGION)
    ct = ctx.client("cloudtrail", region=_NOVA_REGION)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    name = ctx.unique_name("sim2real-xsvc-nah-")
    secret = f"audit-redaction-probe-{uuid.uuid4().hex}"

    calls: dict = {}
    created = nova.create_workflow_definition(name=name, description=secret, clientToken=_token())
    ctx.on_cleanup(_teardown(lambda: nova.delete_workflow_definition(workflowDefinitionName=name),
                             "ResourceNotFoundException"))
    calls["CreateWorkflowDefinition"] = _rid(created)
    got = nova.get_workflow_definition(workflowDefinitionName=name)
    calls["GetWorkflowDefinition"] = _rid(got)
    assert got["name"] == name and got["description"] == secret, (
        f"GetWorkflowDefinition answered name {got['name']!r} with another description"
    )
    calls["ListWorkflowDefinitions"] = _rid(nova.list_workflow_definitions())

    model_id, version = _model(nova)
    run_id = nova.create_workflow_run(
        workflowDefinitionName=name, modelId=model_id, clientToken=_token(),
        clientInfo={"compatibilityVersion": version},
    )["workflowRunId"]
    ctx.on_cleanup(_teardown(
        lambda: nova.delete_workflow_run(workflowDefinitionName=name, workflowRunId=run_id),
        "ResourceNotFoundException"))
    assert isinstance(run_id, str) and _UUID.fullmatch(run_id), (
        f"CreateWorkflowRun answered a workflowRunId that is no UUID: {type(run_id).__name__} "
        f"of length {len(run_id) if isinstance(run_id, str) else 0}"
    )
    calls["GetWorkflowRun"] = _rid(
        nova.get_workflow_run(workflowDefinitionName=name, workflowRunId=run_id))
    calls["ListWorkflowRuns"] = _rid(nova.list_workflow_runs(workflowDefinitionName=name))
    session = nova.create_session(workflowDefinitionName=name, workflowRunId=run_id,
                                  clientToken=_token())
    data_rid = _rid(session)
    session_id = session["sessionId"]
    assert isinstance(session_id, str) and _UUID.fullmatch(session_id), (
        f"CreateSession answered a sessionId that is no UUID: {type(session_id).__name__} "
        f"of length {len(session_id) if isinstance(session_id, str) else 0}"
    )
    assert session_id != run_id, "CreateSession answered the workflow run's own id as its sessionId"
    calls["ListSessions"] = _rid(
        nova.list_sessions(workflowDefinitionName=name, workflowRunId=run_id))
    calls["ListActs"] = _rid(nova.list_acts(workflowDefinitionName=name, workflowRunId=run_id,
                                            sessionId=session_id))

    nova.delete_workflow_run(workflowDefinitionName=name, workflowRunId=run_id)
    calls["DeleteWorkflowDefinition"] = _rid(
        nova.delete_workflow_definition(workflowDefinitionName=name))
    # The definition passes through DELETING; a Get is refused once it is gone.
    left = ctx.time_left()
    gone_by = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 600)))
    pause = 1.0
    while True:
        try:
            state = nova.get_workflow_definition(workflowDefinitionName=name)["status"]
        except ClientError as exc:
            refused = (exc.response, (exc.response["Error"]["Code"],
                                      exc.response["Error"]["Message"]))
            break
        assert time.monotonic() < gone_by, f"the deleted definition still reads as {state!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert refused[1] == _NOT_FOUND, f"a Get of the deleted definition was answered {refused[1]!r}"
    refused_rid = _rid(refused[0])

    wanted = set(calls.values()) | {refused_rid}
    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(5.0, min(_HISTORY_BUDGET_S, left - 120))
    deadline = time.monotonic() + budget
    records: dict = {}
    pause = 2.0
    while True:
        _history(ct, since, records)
        if wanted <= set(records):
            break
        if time.monotonic() > deadline:
            missing = sorted(op for op, rid in calls.items() if rid not in records)
            raise AssertionError(
                f"after {budget:.0f}s event history lacked {missing!r}; refused Get delivered: "
                f"{refused_rid in records!r}; {len(records)} record(s) from {_SOURCE} read"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    # Keep reading for a further window, so a CreateSession record delivered after the
    # management records is still found.
    settle_by = time.monotonic() + _SETTLE_S
    pause = 2.0
    while time.monotonic() < settle_by and data_rid not in records:
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        _history(ct, since, records)

    read_only = {"CreateWorkflowDefinition": False, "DeleteWorkflowDefinition": False}
    shapes = {op: {f: records[rid].get(f) for f in (
        "eventSource", "eventName", "eventCategory", "managementEvent", "readOnly", "errorCode",
        "awsRegion", "recipientAccountId")} for op, rid in calls.items()}
    assert shapes == {op: {
        "eventSource": _SOURCE, "eventName": op, "eventCategory": "Management",
        "managementEvent": True, "readOnly": read_only.get(op, True), "errorCode": None,
        "awsRegion": _NOVA_REGION, "recipientAccountId": ctx.account,
    } for op in calls}, f"the journey's calls were recorded as {shapes!r}"

    bad = records[refused_rid]
    bad_shape = {f: bad.get(f) for f in ("eventName", "readOnly", "errorCode", "errorMessage")}
    assert bad_shape == {"eventName": "GetWorkflowDefinition", "readOnly": True,
                         "errorCode": _NOT_FOUND[0], "errorMessage": _NOT_FOUND[1]}, (
        f"the refused Get of the deleted definition was recorded as {bad_shape!r}"
    )
    for op in ("CreateWorkflowDefinition", "GetWorkflowDefinition", "DeleteWorkflowDefinition"):
        params = json.dumps(records[calls[op]].get("requestParameters"))
        assert name in params, f"the {op} record names {params} rather than its definition"
    create_rec = json.dumps(records[calls["CreateWorkflowDefinition"]])
    assert secret not in create_rec, "the CreateWorkflowDefinition record carries the description"
    # Every management call made after CreateSession was delivered and reads went on for a
    # further window, so the session's data event has had every chance to appear.
    assert data_rid not in records, (
        f"CreateSession reached event history as {records[data_rid].get('eventCategory')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

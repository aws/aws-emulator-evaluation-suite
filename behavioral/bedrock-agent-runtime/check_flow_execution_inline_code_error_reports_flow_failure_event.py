"""flow-execution-inline-code-error-reports-flow-failure-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-execution-inline-code-error-reports-flow-failure-event"
GROUP = "flow-executions"
SERVICES = ["bedrock-agent-runtime"]

_CODE_NODE = "DoubleQuantity"
# The last expression is the node's output; a ticket without "quantity" raises KeyError.
_CODE = "ticket['quantity'] * 2\n"
_TEN_ALNUM = re.compile(r"[0-9A-Za-z]{10}")
_NUMERIC_VERSION = re.compile(r"[0-9]{1,5}")


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the time the check has left less ``reserve_s``, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _definition() -> dict:
    return {
        "nodes": [
            {
                "name": "TicketIn",
                "type": "Input",
                "outputs": [{"name": "document", "type": "Object"}],
            },
            {
                "name": _CODE_NODE,
                "type": "InlineCode",
                "configuration": {"inlineCode": {"code": _CODE, "language": "Python_3"}},
                "inputs": [{"name": "ticket", "type": "Object", "expression": "$.data"}],
                "outputs": [{"name": "response", "type": "Number"}],
            },
            {
                "name": "TicketOut",
                "type": "Output",
                "inputs": [{"name": "document", "type": "Number", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "in_to_code",
                "source": "TicketIn",
                "target": _CODE_NODE,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "ticket"}},
            },
            {
                "name": "code_to_out",
                "source": _CODE_NODE,
                "target": "TicketOut",
                "type": "Data",
                "configuration": {
                    "data": {"sourceOutput": "response", "targetInput": "document"}
                },
            },
        ],
    }


def _flow_role(ctx, iam) -> str:
    """A role the Flows service may assume for flows in this account; inline code needs no grant."""
    name = ctx.unique_name("sim2real-flowcode-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_flow(ctx, agent, role_arn: str) -> str:
    """CreateFlow, retried while the new role is not yet assumable (bounded, backing off)."""
    name = ctx.unique_name("sim2real-flowcode-")
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=name,
                executionRoleArn=role_arn,
                definition=_definition(),
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
            "ResourceNotFoundException",
        )
    )
    assert _TEN_ALNUM.fullmatch(flow_id), f"flow id is {len(flow_id)} chars, not 10 alphanumerics"
    return flow_id


def _prepare(ctx, agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + _budget(ctx, 120.0, 60.0)
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Prepared", f"flow preparation ended in {status!r}, expected 'Prepared'"


def _run_to_end(ctx, runtime, flow_id: str, alias_id: str, document: dict) -> tuple[str, dict]:
    arn = runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[
            {"nodeName": "TicketIn", "nodeOutputName": "document", "content": {"document": document}}
        ],
    )["executionArn"]
    shape = (
        rf"arn:aws:bedrock:{ctx.region}:{ctx.account}:flow/{flow_id}/alias/{alias_id}"
        r"/execution/[a-zA-Z0-9-]{1,36}"
    )
    assert re.fullmatch(shape, arn), "executionArn is not an execution ARN under this flow alias"
    deadline = time.monotonic() + _budget(ctx, 240.0, 60.0)
    while True:
        got = runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn
        )
        if got["status"] != "Running" or time.monotonic() > deadline:
            return arn, got
        time.sleep(2)


def _events(runtime, flow_id: str, alias_id: str, arn: str, event_type: str) -> list[dict]:
    out: list[dict] = []
    kwargs = {
        "flowIdentifier": flow_id,
        "flowAliasIdentifier": alias_id,
        "executionIdentifier": arn,
        "eventType": event_type,
    }
    while True:
        page = runtime.list_flow_execution_events(**kwargs)
        out.extend(page["flowExecutionEvents"])
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _events_with(ctx, runtime, flow_id, alias_id, arn, event_type, member) -> list[dict]:
    """Re-read one event type of a finished execution until an event carries ``member`` or a
    bounded deadline passes, since events may be listed after the terminal status."""
    deadline = time.monotonic() + _budget(ctx, 90.0, 30.0)
    while True:
        events = _events(runtime, flow_id, alias_id, arn, event_type)
        if any(member in e for e in events) or time.monotonic() > deadline:
            return events
        time.sleep(2)


def _kinds(events: list[dict]) -> list[str]:
    return sorted(k for e in events for k in e if k != "ResponseMetadata")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An inline code node that raises fails its flow execution: it ends Failed, and its flow and
    node events carry a DEPENDENCY_FAILED failure naming the node, while a good input through
    the same alias succeeds and emits the computed output.
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _flow_role(ctx, iam)
    flow_id = _create_flow(ctx, agent, role_arn)
    _prepare(ctx, agent, flow_id)
    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_version(
                flowIdentifier=flow_id, flowVersion=version, skipResourceInUseCheck=True
            ),
            "ResourceNotFoundException",
        )
    )
    assert _NUMERIC_VERSION.fullmatch(version), f"flow version was {version!r}, expected a number"
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2real-flowcode-"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
            "ResourceNotFoundException",
        )
    )
    assert _TEN_ALNUM.fullmatch(alias_id), (
        f"flow alias id is {len(alias_id)} chars, not 10 alphanumerics"
    )

    good_arn, good = _run_to_end(ctx, runtime, flow_id, alias_id, {"quantity": 21})
    assert good["status"] == "Succeeded", f"the control execution ended {good!r}"
    good_flow = _events_with(ctx, runtime, flow_id, alias_id, good_arn, "Flow", "flowOutputEvent")
    outputs = [e["flowOutputEvent"] for e in good_flow if "flowOutputEvent" in e]
    values = [(f["name"], f["content"]["document"]) for o in outputs for f in o["fields"]]
    assert values == [("document", 42)], (
        f"the control execution's output events were {outputs!r}, expected one carrying 42"
    )
    assert not [e for e in good_flow if "flowFailureEvent" in e], (
        f"the succeeding execution reported a flow failure: {_kinds(good_flow)!r}"
    )

    bad_arn, bad = _run_to_end(ctx, runtime, flow_id, alias_id, {"amount": 21})
    assert bad["status"] == "Failed", f"the execution whose code raised ended {bad!r}"
    bad_flow = _events_with(ctx, runtime, flow_id, alias_id, bad_arn, "Flow", "flowFailureEvent")
    failures = [e["flowFailureEvent"] for e in bad_flow if "flowFailureEvent" in e]
    assert len(failures) == 1, f"expected one flow failure event, got kinds {_kinds(bad_flow)!r}"
    assert failures[0]["errorCode"] == "DEPENDENCY_FAILED", (
        f"flow failure errorCode was {failures[0]['errorCode']!r}: {failures[0]['errorMessage']!r}"
    )
    assert failures[0]["errorMessage"] == f"Node {_CODE_NODE} execution failed", (
        f"flow failure errorMessage was {failures[0]['errorMessage']!r}"
    )
    assert not [e for e in bad_flow if "flowOutputEvent" in e], (
        f"the failed execution still emitted an output: {_kinds(bad_flow)!r}"
    )
    bad_nodes = _events_with(ctx, runtime, flow_id, alias_id, bad_arn, "Node", "nodeFailureEvent")
    node_failures = [e["nodeFailureEvent"] for e in bad_nodes if "nodeFailureEvent" in e]
    seen = [(f["nodeName"], f["errorCode"], f["errorMessage"]) for f in node_failures]
    assert seen == [
        (_CODE_NODE, "DEPENDENCY_FAILED", "Code execution failed due to runtime failure.")
    ], f"node failure events were {seen!r}, expected one runtime failure on {_CODE_NODE!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

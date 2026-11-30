"""flow-execution-input-type-mismatch-fails-before-any-node."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-execution-input-type-mismatch-fails-before-any-node"
GROUP = "flow-executions"
SERVICES = ["bedrock-agent-runtime"]

_CODE_NODE = "TripleCount"
# The last expression is the node's output.
_CODE = "count * 3\n"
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
                "name": "CountIn",
                "type": "Input",
                "outputs": [{"name": "document", "type": "Number"}],
            },
            {
                "name": _CODE_NODE,
                "type": "InlineCode",
                "configuration": {"inlineCode": {"code": _CODE, "language": "Python_3"}},
                "inputs": [{"name": "count", "type": "Number", "expression": "$.data"}],
                "outputs": [{"name": "response", "type": "Number"}],
            },
            {
                "name": "CountOut",
                "type": "Output",
                "inputs": [{"name": "document", "type": "Number", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "in_to_code",
                "source": "CountIn",
                "target": _CODE_NODE,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "count"}},
            },
            {
                "name": "code_to_out",
                "source": _CODE_NODE,
                "target": "CountOut",
                "type": "Data",
                "configuration": {
                    "data": {"sourceOutput": "response", "targetInput": "document"}
                },
            },
        ],
    }


def _flow_role(ctx, iam) -> str:
    """A role the Flows service may assume for flows in this account; inline code needs no grant."""
    name = ctx.unique_name("sim2real-flowtype-")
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
    name = ctx.unique_name("sim2real-flowtype-")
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


def _run_to_end(ctx, runtime, flow_id: str, alias_id: str, document: object) -> tuple[str, dict]:
    arn = runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[
            {"nodeName": "CountIn", "nodeOutputName": "document", "content": {"document": document}}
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


def _events_when(ctx, runtime, flow_id, alias_id, arn, event_type, ready) -> list[dict]:
    """Re-read one event type of a finished execution until ``ready(events)`` holds or a bounded
    deadline passes, since events may be listed after the terminal status."""
    deadline = time.monotonic() + _budget(ctx, 90.0, 30.0)
    while True:
        events = _events(runtime, flow_id, alias_id, arn, event_type)
        if ready(events) or time.monotonic() > deadline:
            return events
        time.sleep(2)


def _nodes_after_settling(runtime, flow_id, alias_id, arn) -> list[dict]:
    """Node events of a failed execution, re-read across a settling window so that node events
    listed late are still seen; returns the first non-empty read, else the empty list."""
    for _ in range(15):
        events = _events(runtime, flow_id, alias_id, arn, "Node")
        if events:
            return events
        time.sleep(2)
    return _events(runtime, flow_id, alias_id, arn, "Node")


def _node_names(events: list[dict]) -> set[str]:
    return {
        body["nodeName"]
        for e in events
        for key, body in e.items()
        if key != "ResponseMetadata" and isinstance(body, dict) and "nodeName" in body
    }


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
    """A flow execution whose input does not match the Input node's Number type ends Failed with
    one flow failure event and no node events, while a numeric input through the same alias
    succeeds with the computed output.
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
        name=ctx.unique_name("sim2real-flowtype-"),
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

    good_arn, good = _run_to_end(ctx, runtime, flow_id, alias_id, 14)
    assert good["status"] == "Succeeded", f"the control execution ended {good!r}"
    good_flow = _events_when(
        ctx, runtime, flow_id, alias_id, good_arn, "Flow",
        lambda evs: any("flowOutputEvent" in e for e in evs),
    )
    outputs = [e["flowOutputEvent"] for e in good_flow if "flowOutputEvent" in e]
    values = [(f["name"], f["content"]["document"]) for o in outputs for f in o["fields"]]
    assert values == [("document", 42)], (
        f"the control execution's output events were {outputs!r}, expected one carrying 42"
    )
    good_nodes = _events_when(
        ctx, runtime, flow_id, alias_id, good_arn, "Node",
        lambda evs: _CODE_NODE in _node_names(evs),
    )
    assert _CODE_NODE in _node_names(good_nodes), (
        f"the control execution listed node events for {sorted(_node_names(good_nodes))!r}, "
        f"expected {_CODE_NODE!r} among them"
    )

    bad_arn, bad = _run_to_end(ctx, runtime, flow_id, alias_id, "fourteen")
    assert bad["status"] == "Failed", f"the execution with a string input ended {bad!r}"
    bad_flow = _events_when(
        ctx, runtime, flow_id, alias_id, bad_arn, "Flow",
        lambda evs: any("flowFailureEvent" in e for e in evs),
    )
    bad_nodes = _nodes_after_settling(runtime, flow_id, alias_id, bad_arn)
    failures = [
        (e["flowFailureEvent"]["errorCode"], e["flowFailureEvent"]["errorMessage"])
        for e in bad_flow
        if "flowFailureEvent" in e
    ]
    assert failures == [("DEPENDENCY_FAILED", "Error resolving flow input parameters")], (
        f"the string input's flow failure events were {failures!r}; kinds {_kinds(bad_flow)!r}"
    )
    assert not [e for e in bad_flow if "flowOutputEvent" in e], (
        f"the failed execution still emitted an output: {_kinds(bad_flow)!r}"
    )
    assert bad_nodes == [], f"a node ran on the mistyped input: {_kinds(bad_nodes)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

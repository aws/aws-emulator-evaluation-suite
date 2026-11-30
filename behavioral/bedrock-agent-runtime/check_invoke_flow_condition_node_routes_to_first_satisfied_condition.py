"""invoke-flow-condition-node-routes-to-first-satisfied-condition."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-condition-node-routes-to-first-satisfied-condition"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "Entry"
_ROUTER = "Router"
_LARGE, _MEDIUM, _SMALL = "LargeSink", "MediumSink", "SmallSink"
_DRAFT_ALIAS = "TSTALIASID"
_PREPARE_BUDGET_S = 120.0


@tags("axis:happy-path", "cap:c3", "cap:c6", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Condition node sends each InvokeFlow input down the first condition it satisfies, in
    declared order, compares with strict '>', and falls to the default branch otherwise.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-nodes.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _create_role(ctx, iam)
    flow_id = _create_flow(ctx, agent, role_arn, _definition())
    _prepare(agent, flow_id)

    label = ctx.unique_name("route")
    # 101 satisfies both 'amount > 100' and 'amount > 10': the earlier condition wins.
    # 100 is not '> 100', so it lands on the second condition; 10 satisfies neither.
    expected = {101: _LARGE, 100: _MEDIUM, 10: _SMALL}
    routed = {}
    for amount, sink in expected.items():
        tag = f"{label}-{amount}"
        events = _invoke(runtime, flow_id, {"amount": amount, "tag": tag})
        output = _only_output(events, amount)
        routed[amount] = output["nodeName"]
        assert output["content"]["document"] == tag, (
            f"amount={amount}: the sink must emit the tag extracted from this input, {tag!r}; "
            f"got {output['content']['document']!r}"
        )
    assert routed == expected, (
        f"Condition node routing by amount must be {expected!r} (first satisfied condition in "
        f"declared order, strict '>', else default); got {routed!r}"
    )


def _definition() -> dict:
    sinks = [_LARGE, _MEDIUM, _SMALL]
    nodes = [
        {"type": "Input", "name": _ENTRY, "outputs": [{"name": "document", "type": "Object"}]},
        {
            "type": "Condition",
            "name": _ROUTER,
            "inputs": [{"name": "amount", "type": "Number", "expression": "$.data.amount"}],
            "configuration": {
                "condition": {
                    "conditions": [
                        {"name": "Large", "expression": "amount > 100"},
                        {"name": "Medium", "expression": "amount > 10"},
                        {"name": "default"},
                    ]
                }
            },
        },
    ] + [
        {"type": "Output", "name": s, "inputs": [{"name": "document", "type": "String", "expression": "$.data.tag"}]}
        for s in sinks
    ]
    connections = [
        {
            "name": "EntryToRouter",
            "source": _ENTRY,
            "target": _ROUTER,
            "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "amount"}},
        }
    ]
    for sink, condition in zip(sinks, ("Large", "Medium", "default")):
        connections.append(
            {
                "name": f"EntryTo{sink}",
                "source": _ENTRY,
                "target": sink,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        )
        connections.append(
            {
                "name": f"RouterTo{sink}",
                "source": _ROUTER,
                "target": sink,
                "type": "Conditional",
                "configuration": {"conditional": {"condition": condition}},
            }
        )
    return {"nodes": nodes, "connections": connections}


def _only_output(events: list[dict], amount: int) -> dict:
    """The single flowOutputEvent of a successful run, checked against its terminal event."""
    errors = [k for e in events for k in e if k.endswith("Exception")]
    assert errors == [], f"amount={amount}: the stream carried error member(s) {errors!r}: {events!r}"
    outputs = [e["flowOutputEvent"] for e in events if "flowOutputEvent" in e]
    assert len(outputs) == 1, (
        f"amount={amount}: exactly one branch runs, so exactly one flowOutputEvent is expected; "
        f"got {len(outputs)}: {outputs!r}"
    )
    last = events[-1].get("flowCompletionEvent", {}).get("completionReason")
    assert last == "SUCCESS", (
        f"amount={amount}: the stream must end on flowCompletionEvent SUCCESS; last event "
        f"{events[-1]!r}"
    )
    return outputs[0]


def _invoke(runtime, flow_id: str, document) -> list[dict]:
    resp = runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier=_DRAFT_ALIAS,
        inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": document}}],
    )
    return [dict(e) for e in resp["responseStream"]]


def _create_role(ctx, iam) -> str:
    """A role Bedrock may assume for the flow; the flow calls nothing, so it holds no policy."""
    name = ctx.unique_name("sim2real-route-flow-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_flow(ctx, agent, role_arn: str, definition: dict) -> str:
    """CreateFlow, retried a bounded number of times while the new role propagates."""
    name = ctx.unique_name("sim2realroute")
    delay = 2.0
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=name, executionRoleArn=role_arn, definition=definition, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(lambda fid=flow_id: _delete_flow(agent, fid))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", flow_id), (
        f"CreateFlow must return an id of 10 alphanumerics; got {len(flow_id)} chars, "
        f"alphanumeric={flow_id.isalnum()}"
    )
    return flow_id


def _prepare(agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + _PREPARE_BUDGET_S
    while True:
        flow = agent.get_flow(flowIdentifier=flow_id)
        if flow["status"] == "Prepared":
            return
        if flow["status"] == "Failed" or time.monotonic() > deadline:
            raise AssertionError(
                f"PrepareFlow must bring the flow to Prepared; status {flow['status']!r}, "
                f"validations {flow.get('validations')!r}"
            )
        time.sleep(2)


def _delete_flow(agent, flow_id: str) -> None:
    """Delete the flow and wait until GetFlow no longer finds it."""
    _teardown(
        lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
        "ResourceNotFoundException",
    )()
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the flow was still readable 60 s after DeleteFlow")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

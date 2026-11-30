"""invoke-flow-alias-of-another-flow-streams-resource-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-alias-of-another-flow-streams-resource-not-found"
GROUP = "event-stream-errors"
SERVICES = ["bedrock-agent-runtime"]

_IN = "Entry"
_OUT = "Exit"
_RESOURCE_ID = re.compile(r"[0-9a-zA-Z]{10}")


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


def _echo_definition() -> dict:
    return {
        "nodes": [
            {"type": "Input", "name": _IN, "outputs": [{"name": "document", "type": "String"}]},
            {
                "type": "Output",
                "name": _OUT,
                "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "EntryToExit",
                "source": _IN,
                "target": _OUT,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }


def _flow_role(ctx) -> str:
    """A role only Bedrock in this account may assume; flows of Input and Output nodes need no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-flowalias-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK[:250]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_flow(agent, flow_id: str) -> None:
    agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    for _ in range(10):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"flow {flow_id!r} was still readable 20 s after DeleteFlow")


def _published_flow(ctx, agent, role_arn: str) -> tuple[str, str]:
    """A prepared echo flow with version 1 behind a new alias: (flow id, alias id)."""
    flow_id = None
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2realflowalias"),
                executionRoleArn=role_arn,
                definition=_echo_definition(),
                tags={"sim2real": CHECK[:250]},
            )["id"]
            break
        except ClientError as exc:
            # A role created moments ago may not be visible to Bedrock yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert flow_id is not None and _RESOURCE_ID.fullmatch(flow_id), (
        f"CreateFlow must return a 10-character alphanumeric flow id; got {flow_id!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda fid=flow_id: _delete_flow(agent, fid), "ResourceNotFoundException")
    )

    agent.prepare_flow(flowIdentifier=flow_id)
    status = "Preparing"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30.0)
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Prepared", f"PrepareFlow on a valid echo flow ended in status {status!r}"

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(
        _teardown(
            lambda fid=flow_id, v=version: agent.delete_flow_version(flowIdentifier=fid, flowVersion=v),
            "ResourceNotFoundException",
        )
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2realalias"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK[:250]},
    )["id"]
    assert _RESOURCE_ID.fullmatch(alias_id), (
        f"CreateFlowAlias must return a 10-character alphanumeric alias id; got {alias_id!r}"
    )
    ctx.on_cleanup(
        _teardown(
            lambda fid=flow_id, aid=alias_id: agent.delete_flow_alias(flowIdentifier=fid, aliasIdentifier=aid),
            "ResourceNotFoundException",
        )
    )
    return flow_id, alias_id


def _invoke(runtime, flow_id: str, alias_id: str, text: str):
    return runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _IN, "nodeOutputName": "document", "content": {"document": text}}],
    )


def _events(runtime, flow_id: str, alias_id: str, text: str) -> list[dict]:
    return [dict(e) for e in _invoke(runtime, flow_id, alias_id, text)["responseStream"]]


def _stream_refusal(runtime, flow_id: str, alias_id: str, text: str):
    """(events before the error, code, message) of an error event; raises if the stream completes."""
    resp = _invoke(runtime, flow_id, alias_id, text)
    seen: list[dict] = []
    try:
        for event in resp["responseStream"]:
            seen.append(dict(event))
    except ClientError as exc:
        return seen, exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the response stream to end in an error event; it completed with {seen!r}")


def _assert_echo(events: list[dict], text: str, label: str) -> None:
    outputs = [e["flowOutputEvent"] for e in events if "flowOutputEvent" in e]
    assert [(o["nodeName"], o["content"]["document"]) for o in outputs] == [(_OUT, text)], (
        f"{label}: expected one flowOutputEvent from {_OUT!r} carrying {text!r}; got {outputs!r}"
    )
    assert events[-1] == {"flowCompletionEvent": {"completionReason": "SUCCESS"}}, (
        f"{label}: the stream must end with a SUCCESS flowCompletionEvent; it ended with {events[-1]!r}"
    )


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A flow alias is scoped to its own flow: invoking flow A through flow B's alias answers with a
    stream that ends in a resourceNotFoundException event and runs nothing, while each alias works
    on its own flow."""
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    role_arn = _flow_role(ctx)
    flow_a, alias_a = _published_flow(ctx, agent, role_arn)
    flow_b, alias_b = _published_flow(ctx, agent, role_arn)
    assert flow_a != flow_b and alias_a != alias_b, "the two published flows must have distinct flow and alias ids"

    text_a = ctx.unique_name("sim2real-a-")
    _assert_echo(_events(runtime, flow_a, alias_a, text_a), text_a, "flow A through its own alias")
    text_b = ctx.unique_name("sim2real-b-")
    _assert_echo(_events(runtime, flow_b, alias_b, text_b), text_b, "flow B through its own alias")

    crossed = ctx.unique_name("sim2real-x-")
    seen, code, message = _stream_refusal(runtime, flow_a, alias_b, crossed)
    assert code == "resourceNotFoundException", (
        f"flow A invoked through flow B's alias must end in a resourceNotFoundException event; got {code!r}"
    )
    assert message == "Resource not found, type: FlowAlias", (
        f"the error event must name the missing resource type; got message {message!r}"
    )
    assert seen == [], f"no event may precede the error event, since no node ran; got {seen!r}"

    after = ctx.unique_name("sim2real-a2-")
    _assert_echo(_events(runtime, flow_a, alias_a, after), after, "flow A after the refused call")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

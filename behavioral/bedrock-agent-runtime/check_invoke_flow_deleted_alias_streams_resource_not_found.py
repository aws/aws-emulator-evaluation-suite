"""invoke-flow-deleted-alias-streams-resource-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-deleted-alias-streams-resource-not-found"
GROUP = "event-stream-errors"
SERVICES = ["bedrock-agent-runtime"]

_SOURCE = "Intake"
_SINK = "Result"
_TEN_ALNUM = re.compile(r"[0-9a-zA-Z]{10}")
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
            {"type": "Input", "name": _SOURCE, "outputs": [{"name": "document", "type": "String"}]},
            {
                "type": "Output",
                "name": _SINK,
                "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "IntakeToResult",
                "source": _SOURCE,
                "target": _SINK,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }


def _bedrock_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-flowdel-")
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


def _remove_flow(agent, flow_id: str) -> None:
    """Delete the flow and wait until GetFlow no longer finds it, so the role outlives it."""
    agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    for _ in range(10):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"flow {flow_id!r} still readable 20 s after DeleteFlow")


def _alias_ids(agent, flow_id: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"flowIdentifier": flow_id}
    while True:
        page = agent.list_flow_aliases(**kwargs)
        ids.update(a["id"] for a in page["flowAliasSummaries"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _send(runtime, flow_id: str, alias_id: str, text: str):
    return runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _SOURCE, "nodeOutputName": "document", "content": {"document": text}}],
    )


def _drain(runtime, flow_id: str, alias_id: str, text: str) -> list[dict]:
    return [dict(e) for e in _send(runtime, flow_id, alias_id, text)["responseStream"]]


def _error_event(runtime, flow_id: str, alias_id: str, text: str):
    """(events before the error, code, message); raises when the stream completes without one."""
    resp = _send(runtime, flow_id, alias_id, text)
    before: list[dict] = []
    try:
        for event in resp["responseStream"]:
            before.append(dict(event))
    except ClientError as exc:
        return before, exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the stream completed instead of ending in an error event: {before!r}")


def _assert_returned(events: list[dict], text: str, label: str) -> None:
    docs = [(e["flowOutputEvent"]["nodeName"], e["flowOutputEvent"]["content"]["document"])
            for e in events if "flowOutputEvent" in e]
    assert docs == [(_SINK, text)], f"{label}: expected [({_SINK!r}, {text!r})] as output; got {docs!r}"
    assert events[-1] == {"flowCompletionEvent": {"completionReason": "SUCCESS"}}, (
        f"{label}: the last event must be a SUCCESS completion; got {events[-1]!r}"
    )


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After DeleteFlowAlias, InvokeFlow through that alias answers with a stream ending in a
    resourceNotFoundException event and no output, while the flow itself still runs through its
    TSTALIASID draft alias."""
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    role_arn = _bedrock_role(ctx)

    flow_id = None
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2realflowdel"),
                executionRoleArn=role_arn,
                definition=_definition(),
                tags={"sim2real": CHECK[:250]},
            )["id"]
            break
        except ClientError as exc:
            # The new role may not be visible to Bedrock for a few seconds.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert flow_id is not None and _TEN_ALNUM.fullmatch(flow_id), (
        f"CreateFlow must return a 10-character alphanumeric id; got {flow_id!r}"
    )
    ctx.on_cleanup(_teardown(lambda: _remove_flow(agent, flow_id), "ResourceNotFoundException"))

    agent.prepare_flow(flowIdentifier=flow_id)
    status = "Preparing"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30.0)
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Prepared", f"PrepareFlow ended in {status!r}, expected 'Prepared'"
    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    assert _NUMERIC_VERSION.fullmatch(version), f"CreateFlowVersion must return a numeric version; got {version!r}"
    ctx.on_cleanup(
        _teardown(lambda: agent.delete_flow_version(flowIdentifier=flow_id, flowVersion=version),
                  "ResourceNotFoundException")
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2realdelalias"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK[:250]},
    )["id"]
    assert _TEN_ALNUM.fullmatch(alias_id), (
        f"CreateFlowAlias must return a 10-character alphanumeric id; got {alias_id!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
                  "ResourceNotFoundException")
    )

    live = ctx.unique_name("sim2real-live-")
    _assert_returned(_drain(runtime, flow_id, alias_id, live), live, "the alias before its deletion")

    agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id)
    remaining = _alias_ids(agent, flow_id)
    assert alias_id not in remaining, f"ListFlowAliases still lists the deleted alias among {sorted(remaining)!r}"

    gone = ctx.unique_name("sim2real-gone-")
    before, code, message = _error_event(runtime, flow_id, alias_id, gone)
    assert code == "resourceNotFoundException", (
        f"InvokeFlow through a deleted alias must end in a resourceNotFoundException event; got {code!r}"
    )
    assert message == "Resource not found, type: FlowAlias", f"error event message was {message!r}"
    assert before == [], f"no node may run through a deleted alias; events before the error: {before!r}"

    draft = ctx.unique_name("sim2real-draft-")
    _assert_returned(_drain(runtime, flow_id, "TSTALIASID", draft), draft, "the same flow through TSTALIASID")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""invoke-flow-version-alias-serves-snapshot-after-draft-change."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-version-alias-serves-snapshot-after-draft-change"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_HEAD = "Head"
_GATE = "Cutoff"
_PASS, _HOLD = "PassSink", "HoldSink"


@tags("axis:happy-path", "cap:c3", "cap:c6", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An alias routed to a flow version keeps running that version's condition after the draft
    is edited and re-prepared, while the draft alias runs the edit, for the same input.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-deploy.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _execution_role(ctx, iam)
    name = ctx.unique_name("sim2realsnap")
    flow_id = _make_flow(ctx, agent, name, role_arn, cutoff=100)
    _until_prepared(agent, flow_id)

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(_teardown(
        lambda v=version: agent.delete_flow_version(flowIdentifier=flow_id, flowVersion=v, skipResourceInUseCheck=True),
        "ResourceNotFoundException",
    ))
    assert version == "1", (
        f"the first CreateFlowVersion of a new flow must return numbered version '1', not the "
        f"draft; got {version!r}"
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2realsnapalias"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda a=alias_id: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=a),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", alias_id) and alias_id != "TSTALIASID", (
        f"CreateFlowAlias must return a 10-alphanumeric id other than the draft alias; got "
        f"{len(alias_id)} characters, alphanumeric={alias_id.isalnum()}, "
        f"draft={alias_id == 'TSTALIASID'}"
    )

    note = ctx.unique_name("snap")
    probe = {"level": 50, "note": note}
    pinned_before = _route(runtime, flow_id, alias_id, probe)
    assert pinned_before == [(_HOLD, note)], (
        f"with cutoff 100, level 50 must take the default branch {_HOLD!r} on the version alias; "
        f"got {pinned_before!r}"
    )

    agent.update_flow(
        flowIdentifier=flow_id, name=name, executionRoleArn=role_arn, definition=_definition(cutoff=10)
    )
    _until_prepared(agent, flow_id)

    draft = _route(runtime, flow_id, "TSTALIASID", probe)
    assert draft == [(_PASS, note)], (
        f"the re-prepared draft has cutoff 10, so level 50 must reach {_PASS!r}; got {draft!r}"
    )
    pinned_after = _route(runtime, flow_id, alias_id, probe)
    assert pinned_after == [(_HOLD, note)], (
        f"the alias routes to version {version!r}, whose cutoff is still 100, so level 50 must "
        f"still reach {_HOLD!r} after the draft changed; got {pinned_after!r}"
    )


def _route(runtime, flow_id: str, alias: str, document: dict) -> list[tuple]:
    """(sink, document) per flowOutputEvent of a stream that must complete SUCCESS."""
    resp = runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias,
        inputs=[{"nodeName": _HEAD, "nodeOutputName": "document", "content": {"document": document}}],
    )
    events = [dict(e) for e in resp["responseStream"]]
    reason = events[-1].get("flowCompletionEvent", {}).get("completionReason") if events else None
    assert reason == "SUCCESS", f"alias {alias!r}: stream must complete SUCCESS; events {events!r}"
    return [
        (e["flowOutputEvent"]["nodeName"], e["flowOutputEvent"]["content"]["document"])
        for e in events
        if "flowOutputEvent" in e
    ]


def _definition(*, cutoff: int) -> dict:
    def sink(name):
        return {"type": "Output", "name": name,
                "inputs": [{"name": "document", "type": "String", "expression": "$.data.note"}]}

    def feed(name, target, target_input):
        return {"name": name, "source": _HEAD, "target": target, "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": target_input}}}

    def arm(name, target, condition):
        return {"name": name, "source": _GATE, "target": target, "type": "Conditional",
                "configuration": {"conditional": {"condition": condition}}}

    return {
        "nodes": [
            {"type": "Input", "name": _HEAD, "outputs": [{"name": "document", "type": "Object"}]},
            {"type": "Condition", "name": _GATE,
             "inputs": [{"name": "level", "type": "Number", "expression": "$.data.level"}],
             "configuration": {"condition": {"conditions": [
                 {"name": "Over", "expression": f"level > {cutoff}"}, {"name": "default"}]}}},
            sink(_PASS),
            sink(_HOLD),
        ],
        "connections": [
            feed("HeadLevel", _GATE, "level"),
            feed("HeadPass", _PASS, "document"),
            feed("HeadHold", _HOLD, "document"),
            arm("CutoffPass", _PASS, "Over"),
            arm("CutoffHold", _HOLD, "default"),
        ],
    }


def _execution_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-snap-flow-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _make_flow(ctx, agent, name: str, role_arn: str, *, cutoff: int) -> str:
    sleep_s = 2.0
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=name, executionRoleArn=role_arn, definition=_definition(cutoff=cutoff),
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            # A role created moments ago may not be visible to Bedrock yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(sleep_s)
            sleep_s = min(sleep_s * 2, 10.0)
    ctx.on_cleanup(lambda fid=flow_id: _gone_flow(agent, fid))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", flow_id), (
        f"a CreateFlow id is 10 alphanumerics; got {len(flow_id)} characters, "
        f"alphanumeric={flow_id.isalnum()}"
    )
    return flow_id


def _until_prepared(agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    cutoff_at = time.monotonic() + 120
    while True:
        flow = agent.get_flow(flowIdentifier=flow_id)
        if flow["status"] == "Prepared":
            return
        if flow["status"] == "Failed" or time.monotonic() > cutoff_at:
            raise AssertionError(
                f"flow did not prepare: status {flow['status']!r}, validations {flow.get('validations')!r}"
            )
        time.sleep(2)


def _gone_flow(agent, flow_id: str) -> None:
    """DeleteFlow, then wait for GetFlow to answer not-found."""
    _teardown(lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
              "ResourceNotFoundException")()
    cutoff_at = time.monotonic() + 60
    while time.monotonic() < cutoff_at:
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetFlow still returned the flow 60 s after DeleteFlow")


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

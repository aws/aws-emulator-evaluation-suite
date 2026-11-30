"""invoke-flow-condition-input-type-mismatch-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-condition-input-type-mismatch-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_SOURCE = "Intake"
_GATE = "Threshold"
_ABOVE, _OTHER = "AboveSink", "OtherSink"
_PREPARE_LIMIT_S = 120.0


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Condition input typed Number refuses a string value inside the InvokeFlow stream with
    validationException naming node and types, and runs no branch; the numeric neighbour routes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-nodes.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _role(ctx, iam)
    flow_id = _flow(ctx, agent, role_arn)
    _wait_for_prepared(agent, flow_id)

    marker = ctx.unique_name("typed")

    # Positive control: a number above the threshold reaches AboveSink.
    before = _collect(runtime, flow_id, {"score": 250, "marker": marker})
    assert before["error"] is None, f"the numeric control must succeed; got {before['error']!r}"
    sinks = [(o["nodeName"], o["content"]["document"]) for o in before["outputs"]]
    assert sinks == [(_ABOVE, marker)], (
        f"score=250 must reach {_ABOVE!r} carrying {marker!r}; got {sinks!r}"
    )

    # The same value as a JSON string: the Number-typed Condition input refuses it.
    refused = _collect(runtime, flow_id, {"score": "250", "marker": marker})
    assert refused["error"] is not None, (
        f"a string score must be refused by the Number-typed condition input; the stream "
        f"succeeded with outputs {refused['outputs']!r}"
    )
    expected = (
        "validationException",
        f"Expected type for Node Input score of Node {_GATE} to be NUMBER. Actual type is STRING.",
    )
    assert refused["error"] == expected, f"expected stream error {expected!r}, got {refused['error']!r}"
    assert refused["outputs"] == [], (
        f"a refused input must run no branch, yet the stream emitted {refused['outputs']!r}"
    )

    # The legal neighbour on the same flow, below the threshold, takes the default branch.
    after = _collect(runtime, flow_id, {"score": 5, "marker": marker})
    assert after["error"] is None, f"the numeric neighbour must succeed; got {after['error']!r}"
    sinks = [(o["nodeName"], o["content"]["document"]) for o in after["outputs"]]
    assert sinks == [(_OTHER, marker)], (
        f"score=5 must reach {_OTHER!r} carrying {marker!r}; got {sinks!r}"
    )
    assert after["completion"] == "SUCCESS", (
        f"the neighbour's stream must complete SUCCESS; got {after['completion']!r}"
    )


def _collect(runtime, flow_id: str, document: dict) -> dict:
    """Drain one InvokeFlow stream, keeping what arrived before any stream error."""
    outputs: list[dict] = []
    completion = None
    try:
        resp = runtime.invoke_flow(
            flowIdentifier=flow_id,
            flowAliasIdentifier="TSTALIASID",
            inputs=[{"nodeName": _SOURCE, "nodeOutputName": "document", "content": {"document": document}}],
        )
        for event in resp["responseStream"]:
            if "flowOutputEvent" in event:
                outputs.append(event["flowOutputEvent"])
            if "flowCompletionEvent" in event:
                completion = event["flowCompletionEvent"]["completionReason"]
    except ClientError as err:
        return {"outputs": outputs, "completion": completion,
                "error": (err.response["Error"]["Code"], err.response["Error"].get("Message"))}
    return {"outputs": outputs, "completion": completion, "error": None}


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-typed-flow-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _flow(ctx, agent, role_arn: str) -> str:
    """Intake(Object) -> Threshold(score > 100 | default) -> two String sinks fed the marker."""
    def sink(name: str) -> dict:
        return {"type": "Output", "name": name,
                "inputs": [{"name": "document", "type": "String", "expression": "$.data.marker"}]}

    def data(name: str, target: str, target_input: str) -> dict:
        return {"name": name, "source": _SOURCE, "target": target, "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": target_input}}}

    def branch(name: str, target: str, condition: str) -> dict:
        return {"name": name, "source": _GATE, "target": target, "type": "Conditional",
                "configuration": {"conditional": {"condition": condition}}}

    definition = {
        "nodes": [
            {"type": "Input", "name": _SOURCE, "outputs": [{"name": "document", "type": "Object"}]},
            {"type": "Condition", "name": _GATE,
             "inputs": [{"name": "score", "type": "Number", "expression": "$.data.score"}],
             "configuration": {"condition": {"conditions": [
                 {"name": "Above", "expression": "score > 100"}, {"name": "default"}]}}},
            sink(_ABOVE),
            sink(_OTHER),
        ],
        "connections": [
            data("IntakeScore", _GATE, "score"),
            data("IntakeAbove", _ABOVE, "document"),
            data("IntakeOther", _OTHER, "document"),
            branch("GateAbove", _ABOVE, "Above"),
            branch("GateOther", _OTHER, "default"),
        ],
    }
    name = ctx.unique_name("sim2realtyped")
    pause = 2.0
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=name, executionRoleArn=role_arn, definition=definition, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    ctx.on_cleanup(lambda fid=flow_id: _remove_flow(agent, fid))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", flow_id), (
        f"the CreateFlow id must be 10 alphanumeric characters; got length {len(flow_id)}, "
        f"alphanumeric={flow_id.isalnum()}"
    )
    return flow_id


def _wait_for_prepared(agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    stop = time.monotonic() + _PREPARE_LIMIT_S
    while True:
        got = agent.get_flow(flowIdentifier=flow_id)
        if got["status"] == "Prepared":
            return
        if got["status"] == "Failed" or time.monotonic() > stop:
            raise AssertionError(
                f"the flow never reached Prepared: status {got['status']!r}, "
                f"validations {got.get('validations')!r}"
            )
        time.sleep(2)


def _remove_flow(agent, flow_id: str) -> None:
    """DeleteFlow, then poll GetFlow until it answers not-found."""
    _teardown(lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
              "ResourceNotFoundException")()
    stop = time.monotonic() + 60
    while time.monotonic() < stop:
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
        time.sleep(2)
    raise AssertionError("GetFlow still found the flow 60 s after DeleteFlow")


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

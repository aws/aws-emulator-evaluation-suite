"""invoke-flow-mistyped-input-document-rejected-in-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-mistyped-input-document-rejected-in-stream"
GROUP = "validation"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "NumberEntry"
_EXIT = "NumberExit"
_PREPARE_WAIT_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_role_usable(fn):
    """Retry ``fn`` while a just-created role is not yet assumable; at most 10 attempts."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ValidationException") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _numeric_flow(ctx) -> tuple[str, str]:
    """A prepared Input->Output flow whose single input is typed Number, behind a new alias."""
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    role = ctx.unique_name("sim2real-numflow-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    definition = {
        "nodes": [
            {"type": "Input", "name": _ENTRY, "outputs": [{"name": "document", "type": "Number"}]},
            {
                "type": "Output",
                "name": _EXIT,
                "inputs": [{"name": "document", "type": "Number", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "EntryToExit",
                "source": _ENTRY,
                "target": _EXIT,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }
    flow_id = _until_role_usable(
        lambda: agent.create_flow(
            name=ctx.unique_name("sim2real-numflow-"),
            executionRoleArn=role_arn,
            definition=definition,
            tags={"sim2real": CHECK},
        )
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
            "ResourceNotFoundException",
        )
    )
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + _PREPARE_WAIT_S
    status = agent.get_flow(flowIdentifier=flow_id)["status"]
    while status != "Prepared":
        assert status != "Failed", "the two-node Number flow failed to prepare"
        assert time.monotonic() < deadline, f"flow still {status!r} after {_PREPARE_WAIT_S}s"
        time.sleep(2)
        status = agent.get_flow(flowIdentifier=flow_id)["status"]

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_version(flowIdentifier=flow_id, flowVersion=version),
            "ResourceNotFoundException",
        )
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2real-numalias-"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
            "ResourceNotFoundException",
        )
    )
    return flow_id, alias_id


def _invoke(runtime, flow_id: str, alias_id: str, document):
    """InvokeFlow on the entry node; returns (HTTP status, events before any error, error or None)."""
    resp = runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": document}}],
    )
    events: list[dict] = []
    try:
        for event in resp["responseStream"]:
            events.append(dict(event))
    except ClientError as exc:
        return resp["ResponseMetadata"]["HTTPStatusCode"], events, exc
    return resp["ResponseMetadata"]["HTTPStatusCode"], events, None


def _assert_passes_number(runtime, flow_id: str, alias_id: str, value: int, leg: str) -> None:
    status, events, err = _invoke(runtime, flow_id, alias_id, value)
    assert err is None, f"{leg}: a Number document {value!r} ended the stream with {err!r}"
    assert status == 200, f"{leg}: InvokeFlow answered HTTP {status!r}, expected 200"
    outputs = [e["flowOutputEvent"] for e in events if "flowOutputEvent" in e]
    assert len(outputs) == 1, f"{leg}: expected exactly one flowOutputEvent, got {events!r}"
    assert outputs[0]["nodeName"] == _EXIT, f"{leg}: output came from {outputs[0]['nodeName']!r}"
    assert outputs[0]["content"]["document"] == value, (
        f"{leg}: the flow must pass {value!r} through unchanged; got {outputs[0]['content']!r}"
    )
    assert "flowCompletionEvent" in events[-1], f"{leg}: last event was {events[-1]!r}"
    reason = events[-1]["flowCompletionEvent"]["completionReason"]
    assert reason == "SUCCESS", f"{leg}: completionReason was {reason!r}, expected 'SUCCESS'"


def _assert_type_refused(runtime, flow_id: str, alias_id: str, document, actual: str) -> None:
    status, events, err = _invoke(runtime, flow_id, alias_id, document)
    assert err is not None, f"a {actual} document {document!r} was accepted: {events!r}"
    assert status == 200, (
        f"the mistyped document is refused inside the event stream, so InvokeFlow itself must "
        f"answer HTTP 200; got {status!r}"
    )
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    want = (
        "validationException",
        f"Expected type for Node Output document of Node {_ENTRY} to be NUMBER. Actual type is {actual}.",
    )
    assert got == want, f"mistyped {actual} document: expected stream error {want!r}, got {got!r}"
    assert events == [], (
        f"the validation error must end the stream before any node runs; events before it were "
        f"{events!r}"
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A document whose type differs from the Input node's declared Number type is refused by a
    validationException event that ends InvokeFlow's stream, while Number documents still flow.
    """
    runtime = ctx.client("bedrock-agent-runtime")
    flow_id, alias_id = _numeric_flow(ctx)

    _until_role_usable(lambda: _assert_passes_number(runtime, flow_id, alias_id, 42, "control"))
    _assert_type_refused(runtime, flow_id, alias_id, "forty-two", "STRING")
    _assert_type_refused(runtime, flow_id, alias_id, {"value": 42}, "OBJECT")
    _assert_passes_number(runtime, flow_id, alias_id, 7, "after the refusals")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

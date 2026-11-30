"""invoke-flow-unknown-execution-id-streams-validation-exception."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-unknown-execution-id-streams-validation-exception"
GROUP = "event-stream-errors"
SERVICES = ["bedrock-agent-runtime"]

_HEAD = "Prompted"
_TAIL = "Answered"
_FLOW_ID = re.compile(r"[0-9a-zA-Z]{10}")
_EXECUTION_ID = re.compile(r"[0-9a-zA-Z._:-]{2,100}")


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


def _single_turn_flow() -> dict:
    return {
        "nodes": [
            {"type": "Input", "name": _HEAD, "outputs": [{"name": "document", "type": "String"}]},
            {
                "type": "Output",
                "name": _TAIL,
                "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "PromptedToAnswered",
                "source": _HEAD,
                "target": _TAIL,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }


def _service_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-flowexec-")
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


def _purge(agent, flow_id: str) -> None:
    agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    for _ in range(10):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"GetFlow still found {flow_id!r} 20 s after DeleteFlow")


def _start(runtime, flow_id: str, text: str, **extra):
    return runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier="TSTALIASID",
        inputs=[{"nodeName": _HEAD, "nodeOutputName": "document", "content": {"document": text}}],
        **extra,
    )


def _failed_with(runtime, flow_id: str, text: str, execution_id: str):
    """(events before the error, code, message); raises when the stream completes instead."""
    resp = _start(runtime, flow_id, text, executionId=execution_id)
    head: list[dict] = []
    try:
        for event in resp["responseStream"]:
            head.append(dict(event))
    except ClientError as exc:
        return head, exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"executionId {execution_id!r} was accepted; the stream completed with {head!r}")


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An executionId continues only a conversation awaiting input: a never-issued id, or the id of an
    execution that already completed, ends the stream in a validationException event naming that id,
    while the same call without executionId runs the flow."""
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    role_arn = _service_role(ctx)

    flow_id = None
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2realflowexec"),
                executionRoleArn=role_arn,
                definition=_single_turn_flow(),
                tags={"sim2real": CHECK[:250]},
            )["id"]
            break
        except ClientError as exc:
            # A just-created role can take seconds to become visible to Bedrock.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert flow_id is not None and _FLOW_ID.fullmatch(flow_id), (
        f"CreateFlow must return a 10-character alphanumeric id; got {flow_id!r}"
    )
    ctx.on_cleanup(_teardown(lambda: _purge(agent, flow_id), "ResourceNotFoundException"))
    agent.prepare_flow(flowIdentifier=flow_id)
    status = "Preparing"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30.0)
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Prepared", f"PrepareFlow ended in {status!r}, expected 'Prepared'"

    first_text = ctx.unique_name("sim2real-turn-")
    resp = _start(runtime, flow_id, first_text)
    events = [dict(e) for e in resp["responseStream"]]
    assert events[-1] == {"flowCompletionEvent": {"completionReason": "SUCCESS"}}, (
        f"a single-turn flow must complete with SUCCESS; events were {events!r}"
    )
    completed_id = resp.get("executionId")
    assert isinstance(completed_id, str) and _EXECUTION_ID.fullmatch(completed_id), (
        f"InvokeFlow must return the executionId it assigned, 2-100 characters of [0-9a-zA-Z._:-]; got {completed_id!r}"
    )

    never_issued = ctx.unique_name("sim2real-exec-")
    assert completed_id != never_issued, "the completed executionId must differ from the never-issued one"
    for execution_id in (never_issued, completed_id):
        head, code, message = _failed_with(runtime, flow_id, ctx.unique_name("sim2real-next-"), execution_id)
        assert code == "validationException", (
            f"executionId with no pending conversation must end in a validationException event; got {code!r}"
        )
        assert isinstance(message, str) and message.startswith("Error retrieving session context: "), (
            f"expected the message to start with 'Error retrieving session context: '; got {message!r}"
        )
        assert message == f"Error retrieving session context: {execution_id}", (
            f"the message must end with the refused executionId and nothing after it; got {message!r}"
        )
        assert head == [], f"no node may run for an unknown executionId; events before the error: {head!r}"

    again = ctx.unique_name("sim2real-again-")
    events = [dict(e) for e in _start(runtime, flow_id, again)["responseStream"]]
    outputs = [(e["flowOutputEvent"]["nodeName"], e["flowOutputEvent"]["content"]["document"])
               for e in events if "flowOutputEvent" in e]
    assert outputs == [(_TAIL, again)], f"the call without executionId must echo {again!r}; got {outputs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

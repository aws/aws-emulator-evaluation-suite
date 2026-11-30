"""invoke-flow-completed-execution-id-not-resumable-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-completed-execution-id-not-resumable-rejected"
GROUP = "flow-invocation"
SERVICES = ["bedrock-agent-runtime"]


def _absent_ok(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchEntity", "ResourceNotFoundException"):
            raise


def _prepared_passthrough_flow(ctx, agent, iam) -> str:
    """An Input -> Output flow in its prepared draft, with an execution role of its own."""
    role = ctx.unique_name("sim2real-flowresume-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _absent_ok(lambda: iam.delete_role(RoleName=role)))
    iam.put_role_policy(RoleName=role, PolicyName="flow-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "bedrock:GetFlow",
            "Resource": f"arn:aws:bedrock:{ctx.region}:{ctx.account}:flow/*"}]}))
    ctx.on_cleanup(lambda: _absent_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="flow-read")))

    graph = {
        "nodes": [
            {"name": "Source", "type": "Input",
             "outputs": [{"name": "document", "type": "String"}]},
            {"name": "Sink", "type": "Output",
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [{
            "name": "SourceToSink", "source": "Source", "target": "Sink", "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}}}],
    }
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(name=ctx.unique_name("sim2real-flowresume-"),
                                        executionRoleArn=role_arn, definition=graph,
                                        tags={"sim2real": CHECK})["id"]
            break
        except ClientError as exc:
            # The new role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ValidationException") \
                    and attempt < 7:
                time.sleep(2 ** min(attempt, 3))
                continue
            raise
    ctx.on_cleanup(lambda: _absent_ok(
        lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)))
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + 120
    while True:
        state = agent.get_flow(flowIdentifier=flow_id)["status"]
        if state != "Preparing":
            break
        assert time.monotonic() < deadline, "the flow was still Preparing after 120 s"
        time.sleep(2)
    assert state == "Prepared", f"the flow should be Prepared, it is {state!r}"
    return flow_id


def _invoke(runtime, flow_id: str, text: str, **extra) -> tuple[str | None, list, tuple | None]:
    """(executionId header, stream events, (code, message) of an in-stream refusal or None)."""
    resp = runtime.invoke_flow(
        flowIdentifier=flow_id, flowAliasIdentifier="TSTALIASID",
        inputs=[{"nodeName": "Source", "nodeOutputName": "document",
                 "content": {"document": text}}], **extra)
    events: list = []
    try:
        for event in resp["responseStream"]:
            events.append(event)
    except ClientError as exc:
        return resp.get("executionId"), events, (
            exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    return resp.get("executionId"), events, None


def _outputs(events: list) -> list:
    return [ev["flowOutputEvent"]["content"]["document"] for ev in events if "flowOutputEvent" in ev]


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeFlow refuses to continue a finished single-turn execution by its executionId,
    in-stream with validationException and no output, while a fresh invocation still runs.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-multi-turn-invocation.html
    """
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    flow_id = _prepared_passthrough_flow(ctx, agent, ctx.client("iam"))

    first_text = f"payload-{uuid.uuid4().hex}"
    first_id, first_events, first_err = _invoke(runtime, flow_id, first_text)
    assert first_err is None, f"the first invocation was refused: {first_err!r}"
    assert _outputs(first_events) == [first_text], (
        f"the flow should emit its input once, emitted {_outputs(first_events)!r}")
    reasons = [ev["flowCompletionEvent"]["completionReason"]
               for ev in first_events if "flowCompletionEvent" in ev]
    assert reasons == ["SUCCESS"], f"the first invocation completed with {reasons!r}"
    assert first_id, "a successful InvokeFlow should name its execution in the executionId header"

    _, resumed_events, resumed_err = _invoke(
        runtime, flow_id, f"again-{uuid.uuid4().hex}", executionId=first_id)
    assert resumed_err is not None, "continuing the finished execution was not refused"
    code, message = resumed_err
    prefix = "Error retrieving session context: "
    named = message[len(prefix):]
    assert (code == "validationException" and message.startswith(prefix)
            and named and not any(ch.isspace() for ch in named)), (
        f"continuing the finished execution gave {code!r}: {message!r}, expected "
        f"validationException with {prefix!r} and the execution's id")
    assert _outputs(resumed_events) == [], (
        f"the refused continuation still emitted output {_outputs(resumed_events)!r}")

    second_text = f"payload-{uuid.uuid4().hex}"
    second_id, second_events, second_err = _invoke(runtime, flow_id, second_text)
    assert second_err is None, f"a fresh invocation after the refusal failed: {second_err!r}"
    assert _outputs(second_events) == [second_text], (
        f"the fresh invocation emitted {_outputs(second_events)!r}, expected its own input")
    assert second_id and second_id != first_id, (
        "a fresh invocation should run under a new execution id, not the finished one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

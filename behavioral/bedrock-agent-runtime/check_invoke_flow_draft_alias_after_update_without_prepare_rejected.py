"""invoke-flow-draft-alias-after-update-without-prepare-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-draft-alias-after-update-without-prepare-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock-agent-runtime"]

_DRAFT = "TSTALIASID"
_START = "Begin"
_FIRST_SINK = "FirstSink"
_SECOND_SINK = "SecondSink"
_NOT_PREPARED = (
    "validationException",
    "The flow alias is not in prepared state. Retry the request when the state is prepared.",
)


@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """After UpdateFlow, InvokeFlow on the draft alias is refused in-stream until PrepareFlow runs
    again, the refusal leaves the flow NotPrepared, and once prepared the draft serves the edit.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-test.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _new_role(ctx, iam)
    flow_name = ctx.unique_name("sim2realdraft")
    flow_id = _new_flow(ctx, agent, flow_name, role_arn)
    _prepare_and_wait(agent, flow_id)

    payload = ctx.unique_name("draftdoc")
    first = _attempt(runtime, flow_id, payload)
    assert first == ("ok", [(_FIRST_SINK, payload)]), (
        f"the prepared draft must echo {payload!r} through {_FIRST_SINK!r}; got {first!r}"
    )

    agent.update_flow(
        flowIdentifier=flow_id, name=flow_name, executionRoleArn=role_arn, definition=_definition(_SECOND_SINK)
    )
    status = agent.get_flow(flowIdentifier=flow_id)["status"]
    assert status == "NotPrepared", f"UpdateFlow must leave the draft NotPrepared; got {status!r}"

    refused = _attempt(runtime, flow_id, payload)
    assert refused == ("error", _NOT_PREPARED), (
        f"InvokeFlow on an updated, unprepared draft must end in {_NOT_PREPARED!r}; got {refused!r}"
    )
    status = agent.get_flow(flowIdentifier=flow_id)["status"]
    assert status == "NotPrepared", (
        f"a refused InvokeFlow must not prepare the draft; GetFlow status is {status!r}"
    )

    _prepare_and_wait(agent, flow_id)
    again = _attempt(runtime, flow_id, payload)
    assert again == ("ok", [(_SECOND_SINK, payload)]), (
        f"once re-prepared, the identical call must run the updated definition and echo "
        f"{payload!r} through {_SECOND_SINK!r}; got {again!r}"
    )


def _attempt(runtime, flow_id: str, text: str):
    """('ok', [(sink, document)]) for a stream that completes SUCCESS, else ('error', (code, msg))."""
    sinks = []
    try:
        resp = runtime.invoke_flow(
            flowIdentifier=flow_id,
            flowAliasIdentifier=_DRAFT,
            inputs=[{"nodeName": _START, "nodeOutputName": "document", "content": {"document": text}}],
        )
        events = [dict(e) for e in resp["responseStream"]]
    except ClientError as err:
        return "error", (err.response["Error"]["Code"], err.response["Error"].get("Message"))
    for event in events:
        if "flowOutputEvent" in event:
            sinks.append((event["flowOutputEvent"]["nodeName"], event["flowOutputEvent"]["content"]["document"]))
    reason = events[-1].get("flowCompletionEvent", {}).get("completionReason") if events else None
    return ("ok" if reason == "SUCCESS" else f"completion:{reason}"), sinks


def _definition(sink: str) -> dict:
    return {
        "nodes": [
            {"type": "Input", "name": _START, "outputs": [{"name": "document", "type": "String"}]},
            {"type": "Output", "name": sink, "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [
            {"name": "BeginToSink", "source": _START, "target": sink, "type": "Data",
             "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}}}
        ],
    }


def _new_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-draft-flow-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _new_flow(ctx, agent, name: str, role_arn: str) -> str:
    backoff = 2.0
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=name, executionRoleArn=role_arn, definition=_definition(_FIRST_SINK), tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            # Bedrock can refuse a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 10.0)
    ctx.on_cleanup(lambda fid=flow_id: _erase_flow(agent, fid))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", flow_id), (
        f"expected CreateFlow to return a 10-character alphanumeric id; got {len(flow_id)} "
        f"characters, alphanumeric={flow_id.isalnum()}"
    )
    return flow_id


def _prepare_and_wait(agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    end = time.monotonic() + 120
    while True:
        flow = agent.get_flow(flowIdentifier=flow_id)
        if flow["status"] == "Prepared":
            return
        if flow["status"] == "Failed" or time.monotonic() > end:
            raise AssertionError(
                f"PrepareFlow did not reach Prepared: {flow['status']!r}, {flow.get('validations')!r}"
            )
        time.sleep(2)


def _erase_flow(agent, flow_id: str) -> None:
    """DeleteFlow and wait for GetFlow's not-found."""
    _teardown(lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
              "ResourceNotFoundException")()
    end = time.monotonic() + 60
    while time.monotonic() < end:
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetFlow kept returning the flow for 60 s after DeleteFlow")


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

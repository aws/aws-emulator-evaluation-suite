"""invoke-flow-input-type-mismatch-streams-validation-exception."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-input-type-mismatch-streams-validation-exception"
GROUP = "event-stream-errors"
SERVICES = ["bedrock-agent-runtime"]

_START = "Quantity"
_END = "Reported"
_FLOW_ID_SHAPE = re.compile(r"[0-9a-zA-Z]{10}")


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


def _number_flow() -> dict:
    """An Input node typed Number feeding one Output node."""
    return {
        "nodes": [
            {"type": "Input", "name": _START, "outputs": [{"name": "document", "type": "Number"}]},
            {
                "type": "Output",
                "name": _END,
                "inputs": [{"name": "document", "type": "Number", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "QuantityToReported",
                "source": _START,
                "target": _END,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }


def _role(ctx) -> str:
    iam = ctx.client("iam")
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
        Tags=[{"Key": "sim2real", "Value": CHECK[:250]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_flow(agent, flow_id: str) -> None:
    agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    for _ in range(10):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"flow {flow_id!r} was not gone 20 s after DeleteFlow")


def _prepared_draft(ctx, agent, role_arn: str) -> str:
    """A prepared flow, invoked through its draft alias TSTALIASID."""
    flow_id = None
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2realflowtype"),
                executionRoleArn=role_arn,
                definition=_number_flow(),
                tags={"sim2real": CHECK[:250]},
            )["id"]
            break
        except ClientError as exc:
            # The role is new; Bedrock may not see it for a few seconds.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert flow_id is not None and _FLOW_ID_SHAPE.fullmatch(flow_id), (
        f"CreateFlow must return a 10-character alphanumeric flow id; got {flow_id!r}"
    )
    ctx.on_cleanup(_teardown(lambda: _drop_flow(agent, flow_id), "ResourceNotFoundException"))
    agent.prepare_flow(flowIdentifier=flow_id)
    status = "Preparing"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30.0)
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Prepared", f"PrepareFlow of a Number echo flow ended in {status!r}"
    return flow_id


def _call(runtime, flow_id: str, document):
    return runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier="TSTALIASID",
        inputs=[{"nodeName": _START, "nodeOutputName": "document", "content": {"document": document}}],
    )


def _refusal(runtime, flow_id: str, document):
    """(events before the error, code, message) of the stream's error event; raises on completion."""
    resp = _call(runtime, flow_id, document)
    prior: list[dict] = []
    try:
        for event in resp["responseStream"]:
            prior.append(dict(event))
    except ClientError as exc:
        return prior, exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"document {document!r} was accepted; the stream completed with {prior!r}")


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Input node typed Number validates the document at run time: a number flows to the output,
    while a string or an object ends the stream in a validationException event naming both types."""
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    flow_id = _prepared_draft(ctx, agent, _role(ctx))

    events = [dict(e) for e in _call(runtime, flow_id, 37)["responseStream"]]
    outputs = [(e["flowOutputEvent"]["nodeName"], e["flowOutputEvent"]["content"]["document"])
               for e in events if "flowOutputEvent" in e]
    assert outputs == [(_END, 37)], f"a Number document 37 must reach {_END!r} unchanged; outputs were {outputs!r}"
    assert events[-1] == {"flowCompletionEvent": {"completionReason": "SUCCESS"}}, (
        f"the Number document must complete with SUCCESS; last event {events[-1]!r}"
    )

    for document, actual in (("thirty-seven", "STRING"), ({"count": 37}, "OBJECT")):
        prior, code, message = _refusal(runtime, flow_id, document)
        assert code == "validationException", (
            f"a {actual} document for a Number input must end in a validationException event; got {code!r}"
        )
        expected = f"Expected type for Node Output document of Node {_START} to be NUMBER. Actual type is {actual}."
        assert message == expected, f"for a {actual} document expected message {expected!r}; got {message!r}"
        assert prior == [], f"no output may precede the type refusal of a {actual} document; got {prior!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""invoke-flow-iterator-collector-reassembles-array-in-order."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-iterator-collector-reassembles-array-in-order"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_IN = "ListIn"
_SPLIT = "Splitter"
_JOIN = "Joiner"
_OUT = "ListOut"


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Iterator node feeding a Collector node evaluates the Collector's input expression on
    each object item and hands the Output node those values in input order; empty stays empty.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-nodes.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    arn = _flow_role(ctx, iam)
    flow_id = _iterator_flow(ctx, agent, arn)
    _prepared(agent, flow_id)

    stem = ctx.unique_name("item")
    # Deliberately unsorted, with a repeated label, so neither sorting nor de-duplication
    # survives; each object also carries a field the Collector's expression must drop.
    labels = [f"{stem}-delta", f"{stem}-alpha", f"{stem}-charlie", f"{stem}-alpha", f"{stem}-bravo"]
    records = [{"label": text, "rank": pos} for pos, text in enumerate(labels)]
    for sent, want in ((records, labels), ([], [])):
        events = _run(runtime, flow_id, sent)
        bad = [k for e in events for k in e if k.endswith("Exception")]
        assert bad == [], f"input of {len(sent)} item(s): stream error member(s) {bad!r}: {events!r}"
        docs = [e["flowOutputEvent"] for e in events if "flowOutputEvent" in e]
        assert [d["nodeName"] for d in docs] == [_OUT], (
            f"input of {len(sent)} item(s): the collected array leaves through {_OUT!r} once; "
            f"got output events {docs!r}"
        )
        assert docs[0]["content"]["document"] == want, (
            f"the Collector must gather each item's label in input order; sent {sent!r}, "
            f"expected {want!r}, got {docs[0]['content']['document']!r}"
        )
        reason = events[-1].get("flowCompletionEvent", {}).get("completionReason")
        assert reason == "SUCCESS", (
            f"input of {len(sent)} item(s): the stream must end on completion SUCCESS; "
            f"last event {events[-1]!r}"
        )


def _run(runtime, flow_id: str, array: list) -> list[dict]:
    resp = runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier="TSTALIASID",
        inputs=[{"nodeName": _IN, "nodeOutputName": "document", "content": {"document": array}}],
    )
    return [dict(e) for e in resp["responseStream"]]


def _flow_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-iter-flow-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(policy), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return created["Role"]["Arn"]


def _iterator_flow(ctx, agent, role_arn: str) -> str:
    """ListIn(Array) -> Splitter(Object items) -> Joiner($.data.label per item) -> ListOut."""
    def link(name, source, output, target, target_input):
        return {"name": name, "source": source, "target": target, "type": "Data",
                "configuration": {"data": {"sourceOutput": output, "targetInput": target_input}}}

    definition = {
        "nodes": [
            {"type": "Input", "name": _IN, "outputs": [{"name": "document", "type": "Array"}]},
            {"type": "Iterator", "name": _SPLIT,
             "inputs": [{"name": "array", "type": "Array", "expression": "$.data"}],
             "outputs": [{"name": "arrayItem", "type": "Object"}, {"name": "arraySize", "type": "Number"}]},
            {"type": "Collector", "name": _JOIN,
             "inputs": [{"name": "arrayItem", "type": "String", "expression": "$.data.label"},
                        {"name": "arraySize", "type": "Number", "expression": "$.data"}],
             "outputs": [{"name": "collectedArray", "type": "Array"}]},
            {"type": "Output", "name": _OUT,
             "inputs": [{"name": "document", "type": "Array", "expression": "$.data"}]},
        ],
        "connections": [
            link("InToSplit", _IN, "document", _SPLIT, "array"),
            link("SplitItem", _SPLIT, "arrayItem", _JOIN, "arrayItem"),
            link("SplitSize", _SPLIT, "arraySize", _JOIN, "arraySize"),
            link("JoinToOut", _JOIN, "collectedArray", _OUT, "document"),
        ],
    }
    name = ctx.unique_name("sim2realiter")
    wait = 2.0
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=name, executionRoleArn=role_arn, definition=definition, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            # IAM may not yet show the new role to Bedrock.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 10.0)
    ctx.on_cleanup(lambda fid=flow_id: _drop_flow(agent, fid))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", flow_id), (
        f"CreateFlow returns a flow id of exactly 10 alphanumerics; got {len(flow_id)} "
        f"characters, alphanumeric={flow_id.isalnum()}"
    )
    return flow_id


def _prepared(agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    limit = time.monotonic() + 120
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)
        if status["status"] == "Prepared":
            return
        if status["status"] == "Failed" or time.monotonic() > limit:
            raise AssertionError(
                f"expected the iterator flow to prepare; status {status['status']!r}, "
                f"validations {status.get('validations')!r}"
            )
        time.sleep(2)


def _drop_flow(agent, flow_id: str) -> None:
    """Delete the flow and confirm GetFlow reports it gone."""
    _teardown(lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
              "ResourceNotFoundException")()
    limit = time.monotonic() + 60
    while time.monotonic() < limit:
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the iterator flow was still readable 60 s after DeleteFlow")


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

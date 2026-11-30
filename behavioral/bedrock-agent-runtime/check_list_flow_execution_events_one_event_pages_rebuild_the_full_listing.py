"""list-flow-execution-events-one-event-pages-rebuild-the-full-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-flow-execution-events-one-event-pages-rebuild-the-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "Entry"
_EXIT = "Exit"
_TERMINAL = ("Succeeded", "Failed", "TimedOut", "Aborted")


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _until_role_usable(fn):
    """Call fn, backing off while a just-created role is not yet visible to Bedrock."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _wait_for(read, done, what, budget_s=180.0):
    """Poll read() until done(value); raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last {value!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Following ListFlowExecutionEvents' nextToken one event at a time over a finished execution
    returns exactly the events of one untokened page, in the same order, the last page without a token."""
    iam = ctx.client("iam")
    build = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")

    role_name = ctx.unique_name("sim2real-fev-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="flow-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "bedrock:GetFlow",
                "Resource": f"arn:aws:bedrock:{ctx.region}:{ctx.account}:flow/*",
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="flow-read"), "NoSuchEntity"))

    definition = {
        "nodes": [
            {"type": "Input", "name": _ENTRY, "outputs": [{"name": "document", "type": "String"}]},
            {"type": "Output", "name": _EXIT,
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [{
            "name": "EntryToExit", "source": _ENTRY, "target": _EXIT, "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
        }],
    }
    flow_id = _until_role_usable(lambda: build.create_flow(
        name=ctx.unique_name("sim2real-fev-flow-"), executionRoleArn=role_arn,
        definition=definition, tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow(flowIdentifier=flow_id), "ResourceNotFoundException"))

    _until_role_usable(lambda: build.prepare_flow(flowIdentifier=flow_id))
    _wait_for(lambda: build.get_flow(flowIdentifier=flow_id)["status"],
              lambda s: s == "Prepared", "flow Prepared")
    version = build.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow_version(flowIdentifier=flow_id, flowVersion=version),
        "ResourceNotFoundException"))
    alias_id = build.create_flow_alias(
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-fev-alias-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
        "ResourceNotFoundException"))

    execution_arn = _until_role_usable(lambda: rt.start_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document",
                 "content": {"document": "tide tables for the harbour"}}],
    ))["executionArn"]
    where = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias_id,
             "executionIdentifier": execution_arn}
    status = _wait_for(lambda: rt.get_flow_execution(**where)["status"],
                       lambda s: s in _TERMINAL, "a terminal execution status")
    assert status == "Succeeded", f"the pass-through execution must succeed, got {status!r}"

    # One untokened page holds every event of this short execution (the modelled page maximum is 10).
    whole = _wait_for(lambda: rt.list_flow_execution_events(**where, eventType="Node", maxResults=10),
                      lambda r: len(r["flowExecutionEvents"]) >= 2, "the entry and exit node events")
    assert "nextToken" not in whole, (
        f"{len(whole['flowExecutionEvents'])} events fit one page, yet a nextToken came back")
    expected = whole["flowExecutionEvents"]

    paged, token, pages = [], None, 0
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = rt.list_flow_execution_events(**where, eventType="Node", maxResults=1, **kwargs)
        pages += 1
        assert len(page["flowExecutionEvents"]) <= 1, (
            f"maxResults=1 returned {len(page['flowExecutionEvents'])} events")
        paged.extend(page["flowExecutionEvents"])
        token = page.get("nextToken")
        if not token:
            break
        assert pages <= len(expected), (
            f"still handed a nextToken after {pages} one-event pages over {len(expected)} events")

    assert paged == expected, (
        f"one-event pages rebuilt {len(paged)} events {[sorted(e) for e in paged]!r}, "
        f"the single page held {len(expected)} {[sorted(e) for e in expected]!r}")
    exits = [e["nodeInputEvent"]["nodeName"] for e in paged if "nodeInputEvent" in e]
    assert _EXIT in exits, f"the exit node's input event is missing from the paged events: {exits!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

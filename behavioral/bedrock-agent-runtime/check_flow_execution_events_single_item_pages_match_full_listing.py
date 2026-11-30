"""flow-execution-events-single-item-pages-match-full-listing."""
from __future__ import annotations

import json
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-execution-events-single-item-pages-match-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_SOURCE = "Entry"
_SINKS = ("SinkA", "SinkB", "SinkC")
_TERMINAL = ("Succeeded", "Failed", "TimedOut", "Aborted")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListFlowExecutionEvents read one event per page follows each nextToken until a page has none,
    and yields exactly the events of a single ten-event page: none repeated, none lost.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListFlowExecutionEvents.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-create-async.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")

    role_name = ctx.unique_name("sim2real-fxpg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="flow-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "bedrock:GetFlow",
                           "Resource": f"arn:aws:bedrock:{ctx.region}:{ctx.account}:flow/*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="flow-read"), "NoSuchEntity"))

    # One input fanned out to three outputs gives the execution more node events than one page of one.
    nodes = [{"type": "Input", "name": _SOURCE, "outputs": [{"name": "document", "type": "String"}]}]
    links = []
    for sink in _SINKS:
        nodes.append({"type": "Output", "name": sink,
                      "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]})
        links.append({"name": f"{_SOURCE}To{sink}", "source": _SOURCE, "target": sink, "type": "Data",
                      "configuration": {"data": {"sourceOutput": "document",
                                                 "targetInput": "document"}}})

    flow_id = _until_role_usable(lambda: agent.create_flow(
        name=ctx.unique_name("sim2real-fxpg-flow-"), executionRoleArn=role_arn,
        definition={"nodes": nodes, "connections": links}, tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(lambda: _delete_flow(agent, flow_id))

    _until_role_usable(lambda: agent.prepare_flow(flowIdentifier=flow_id))
    _poll(lambda: agent.get_flow(flowIdentifier=flow_id)["status"],
          lambda s: s in ("Prepared", "Failed"), "the flow to finish preparing")
    status = agent.get_flow(flowIdentifier=flow_id)["status"]
    assert status == "Prepared", f"the fan-out flow should prepare; status {status!r}"

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(_teardown(lambda: agent.delete_flow_version(
        flowIdentifier=flow_id, flowVersion=version, skipResourceInUseCheck=True),
        "ResourceNotFoundException"))
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-fxpg-alias-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: agent.delete_flow_alias(
        flowIdentifier=flow_id, aliasIdentifier=alias_id), "ResourceNotFoundException"))

    execution = _until_role_usable(lambda: rt.start_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _SOURCE, "nodeOutputName": "document",
                 "content": {"document": "paged events"}}]))["executionArn"]
    where = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias_id,
             "executionIdentifier": execution}
    final = _poll(lambda: rt.get_flow_execution(**where)["status"], lambda s: s in _TERMINAL,
                  "the execution to reach a terminal status")
    assert final == "Succeeded", f"the fan-out execution should succeed; it ended {final!r}"

    whole = rt.list_flow_execution_events(eventType="Node", maxResults=10, **where)
    assert "nextToken" not in whole, f"a ten-event page should hold every event: {whole!r}"
    reference = [_key(e) for e in whole["flowExecutionEvents"]]
    names = {k[1] for k in reference}
    assert set(_SINKS) | {_SOURCE} <= names, (
        f"node events should name {_SOURCE!r} and every sink {_SINKS!r}; they named {sorted(names)!r}"
    )

    pages = []
    token = None
    for _ in range(len(reference) + 2):
        kwargs = {"eventType": "Node", "maxResults": 1, **where}
        if token:
            kwargs["nextToken"] = token
        page = rt.list_flow_execution_events(**kwargs)
        pages.append([_key(e) for e in page["flowExecutionEvents"]])
        token = page.get("nextToken")
        if not token:
            break
    else:
        raise AssertionError(f"one-event pages kept issuing tokens past {len(reference)} events")

    assert all(len(p) <= 1 for p in pages), f"maxResults=1 pages held more than one event: {pages!r}"
    stepped = [k for p in pages for k in p]
    assert Counter(stepped) == Counter(reference), (
        f"one-event pages should yield exactly the single page's events; paged {stepped!r}, "
        f"single page {reference!r}"
    )


def _key(event: dict) -> tuple:
    """(event kind, node name, timestamp) of one flow execution event."""
    (kind, body), = event.items()
    return kind, body.get("nodeName"), str(body.get("timestamp"))


def _poll(read, done, what: str, attempts: int = 60):
    """Read until ``done`` holds; raises naming ``what`` and the last value otherwise."""
    value = None
    for i in range(attempts):
        value = read()
        if done(value):
            return value
        time.sleep(min(2.0, 0.5 * (i + 1)))
    raise AssertionError(f"gave up waiting for {what}; last value {value!r}")


def _until_role_usable(call, attempts: int = 10):
    """Retry a call while a new execution role is still propagating, with backoff."""
    for i in range(attempts):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or i == attempts - 1:
                raise
            time.sleep(min(2.0 * (i + 1), 10.0))
    raise AssertionError("unreachable")


def _delete_flow(agent, flow_id: str) -> None:
    """Delete the flow and wait until it is gone, so its role outlives it."""
    try:
        agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for i in range(30):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2.0, 0.5 * (i + 1)))
    raise AssertionError(f"flow {flow_id!r} still readable after its delete")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any error but the resource's not-found raises."""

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

"""invoke-flow-condition-node-routes-to-first-matching-condition."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-flow-condition-node-routes-to-first-matching-condition"
GROUP = "routing"
SERVICES = ["bedrock-agent-runtime"]

_FEED = "Reading"
_GATE = "Threshold"
_BRANCHES = ("LargeOut", "PositiveOut", "OtherOut")
_ID_SHAPE = re.compile(r"[0-9a-zA-Z]{10}")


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


def _routing_flow() -> dict:
    """Two ordered conditions that overlap above 10, then the default branch."""
    large, positive, other = _BRANCHES
    nodes = [
        {"type": "Input", "name": _FEED, "outputs": [{"name": "document", "type": "Number"}]},
        {
            "type": "Condition",
            "name": _GATE,
            "inputs": [{"name": "reading", "type": "Number", "expression": "$.data"}],
            "configuration": {
                "condition": {
                    "conditions": [
                        {"name": "Large", "expression": "reading > 10"},
                        {"name": "Positive", "expression": "reading > 0"},
                        {"name": "default"},
                    ]
                }
            },
        },
    ]
    connections = [
        {
            "name": "FeedToGate",
            "source": _FEED,
            "target": _GATE,
            "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "reading"}},
        }
    ]
    for branch, condition in ((large, "Large"), (positive, "Positive"), (other, "default")):
        nodes.append(
            {
                "type": "Output",
                "name": branch,
                "inputs": [{"name": "document", "type": "Number", "expression": "$.data"}],
            }
        )
        connections.append(
            {
                "name": f"FeedTo{branch}",
                "source": _FEED,
                "target": branch,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        )
        connections.append(
            {
                "name": f"GateTo{branch}",
                "source": _GATE,
                "target": branch,
                "type": "Conditional",
                "configuration": {"conditional": {"condition": condition}},
            }
        )
    return {"nodes": nodes, "connections": connections}


def _assumable_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-flowcond-")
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


def _gone(agent, flow_id: str) -> None:
    agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    for _ in range(10):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"flow {flow_id!r} still present 20 s after DeleteFlow")


def _routed(runtime, flow_id: str, alias_id: str, reading) -> list[tuple]:
    resp = runtime.invoke_flow(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": _FEED, "nodeOutputName": "document", "content": {"document": reading}}],
    )
    events = [dict(e) for e in resp["responseStream"]]
    assert events and events[-1] == {"flowCompletionEvent": {"completionReason": "SUCCESS"}}, (
        f"reading {reading!r}: the stream must end in a SUCCESS completion; events were {events!r}"
    )
    return [(e["flowOutputEvent"]["nodeName"], e["flowOutputEvent"]["content"]["document"])
            for e in events if "flowOutputEvent" in e]


@tags("axis:happy-path", "cap:c3", "cap:c6", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A condition node evaluates its conditions in order and sends the document down exactly one
    branch: the earliest true condition wins, a strict > excludes its bound, and the default takes
    the rest."""
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    role_arn = _assumable_role(ctx)

    flow_id = None
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2realflowcond"),
                executionRoleArn=role_arn,
                definition=_routing_flow(),
                tags={"sim2real": CHECK[:250]},
            )["id"]
            break
        except ClientError as exc:
            # Bedrock may not see a role created seconds ago.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert flow_id is not None and _ID_SHAPE.fullmatch(flow_id), (
        f"CreateFlow must return a 10-character alphanumeric flow id; got {flow_id!r}"
    )
    ctx.on_cleanup(_teardown(lambda: _gone(agent, flow_id), "ResourceNotFoundException"))

    agent.prepare_flow(flowIdentifier=flow_id)
    status = "Preparing"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30.0)
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Prepared", f"PrepareFlow of the routing flow ended in {status!r}"
    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(
        _teardown(lambda: agent.delete_flow_version(flowIdentifier=flow_id, flowVersion=version),
                  "ResourceNotFoundException")
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2realcondalias"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK[:250]},
    )["id"]
    assert _ID_SHAPE.fullmatch(alias_id), (
        f"CreateFlowAlias must return a 10-character alphanumeric alias id; got {alias_id!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
                  "ResourceNotFoundException")
    )

    large, positive, other = _BRANCHES
    # 42 satisfies both conditions; only the first listed may fire.
    cases = ((42, large), (11, large), (10, positive), (1, positive), (0, other), (-5, other))
    for reading, branch in cases:
        got = _routed(runtime, flow_id, alias_id, reading)
        assert got == [(branch, reading)], (
            f"reading {reading!r} must reach only {branch!r} carrying {reading!r}; outputs were {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

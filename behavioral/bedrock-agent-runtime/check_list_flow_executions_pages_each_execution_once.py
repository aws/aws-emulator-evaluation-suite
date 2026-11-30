"""list-flow-executions-pages-each-execution-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-flow-executions-pages-each-execution-once"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_TERMINAL = ("Succeeded", "Failed", "TimedOut", "Aborted")
_RUNS = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _passthrough_definition() -> dict:
    """A flow whose input node feeds its output node directly, so no model is invoked."""
    return {
        "nodes": [
            {
                "name": "Start",
                "type": "Input",
                "outputs": [{"name": "document", "type": "String"}],
            },
            {
                "name": "Finish",
                "type": "Output",
                "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "StartToFinish",
                "source": "Start",
                "target": "Finish",
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }


def _flow_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-flowpg-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_flow(ctx, agent, role_arn: str) -> str:
    """CreateFlow, retried while IAM has not yet made the new role assumable."""
    name = ctx.unique_name("sim2real-flowpg-")
    delay = 2.0
    for attempt in range(8):
        try:
            return agent.create_flow(
                name=name,
                executionRoleArn=role_arn,
                definition=_passthrough_definition(),
                tags={"sim2real": CHECK},
            )["id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _poll(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _wait_execution_gone_or_terminal(runtime, flow_id: str, alias_id: str, arn: str) -> None:
    """Cleanup waits until an execution has ended before its flow is deleted."""
    def read():
        try:
            return runtime.get_flow_execution(
                flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn
            )["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "gone"
            raise

    _poll(read, lambda s: s in _TERMINAL or s == "gone", budget_s=60, what="execution")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListFlowExecutions at one item per page walks every execution of the flow exactly once,
    each page's nextToken leading to the next, and the last page carries no nextToken.
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _flow_role(ctx, iam)
    flow_id = _create_flow(ctx, agent, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
            "ResourceNotFoundException",
        )
    )

    agent.prepare_flow(flowIdentifier=flow_id)
    status = _poll(
        lambda: agent.get_flow(flowIdentifier=flow_id)["status"],
        lambda s: s == "Prepared",
        budget_s=120,
        what="flow preparation",
    )
    assert status == "Prepared", f"expected the flow to reach Prepared, got {status!r}"

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_version(
                flowIdentifier=flow_id, flowVersion=version, skipResourceInUseCheck=True
            ),
            "ResourceNotFoundException",
        )
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2real-flowpg-"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
            "ResourceNotFoundException",
        )
    )

    started = []
    for i in range(_RUNS):
        arn = runtime.start_flow_execution(
            flowIdentifier=flow_id,
            flowAliasIdentifier=alias_id,
            inputs=[
                {
                    "nodeName": "Start",
                    "nodeOutputName": "document",
                    "content": {"document": f"page item {i}"},
                }
            ],
        )["executionArn"]
        started.append(arn)
        ctx.on_cleanup(
            lambda a=arn: _wait_execution_gone_or_terminal(runtime, flow_id, alias_id, a)
        )

    for arn in started:
        final = _poll(
            lambda a=arn: runtime.get_flow_execution(
                flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=a
            )["status"],
            lambda s: s == "Succeeded",
            budget_s=120,
            what="flow execution",
        )
        assert final == "Succeeded", f"expected a pass-through execution to succeed, got {final!r}"

    pages = []
    token = None
    for _ in range(_RUNS + 3):
        kwargs = {"flowIdentifier": flow_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = runtime.list_flow_executions(**kwargs)
        pages.append([s["executionArn"] for s in page["flowExecutionSummaries"]])
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"paging did not end after {len(pages)} pages of one item"

    assert all(len(p) <= 1 for p in pages), (
        f"expected at most 1 summary per page at maxResults=1, got sizes {[len(p) for p in pages]!r}"
    )
    listed = [arn for p in pages for arn in p]
    assert len(listed) == len(set(listed)), (
        f"an execution was listed twice across {len(pages)} pages ({len(listed)} rows, "
        f"{len(set(listed))} distinct)"
    )
    assert sorted(listed) == sorted(started), (
        f"expected exactly the {len(started)} started executions across the pages, got "
        f"{len(listed)} rows, {len(set(listed) & set(started))} of them started by this flow"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

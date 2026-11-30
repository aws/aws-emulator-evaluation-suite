"""get-flow-execution-through-another-alias-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flow-execution-through-another-alias-rejected"
GROUP = "scoping"
SERVICES = ["bedrock-agent-runtime"]

_TERMINAL = ("Succeeded", "Failed", "TimedOut", "Aborted")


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
    name = ctx.unique_name("sim2real-flowal-")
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
    name = ctx.unique_name("sim2real-flowal-")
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _alias(ctx, agent, flow_id: str, version: str) -> str:
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2real-flowal-"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
            "ResourceNotFoundException",
        )
    )
    return alias_id


def _listed(runtime, flow_id: str, alias_id: str) -> list:
    arns, token = [], None
    for _ in range(10):
        kwargs = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias_id}
        if token:
            kwargs["nextToken"] = token
        page = runtime.list_flow_executions(**kwargs)
        arns += [s["executionArn"] for s in page["flowExecutionSummaries"]]
        token = page.get("nextToken")
        if not token:
            return arns
    raise AssertionError("ListFlowExecutions kept returning a nextToken after 10 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A flow execution belongs to the alias it was started on: GetFlowExecution through a second
    alias of the same flow refuses it, and ListFlowExecutions for that alias omits it.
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
    started_on = _alias(ctx, agent, flow_id, version)
    other = _alias(ctx, agent, flow_id, version)

    arn = runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=started_on,
        inputs=[
            {"nodeName": "Start", "nodeOutputName": "document", "content": {"document": "scoped"}}
        ],
    )["executionArn"]
    ctx.on_cleanup(lambda: _wait_execution_gone_or_terminal(runtime, flow_id, started_on, arn))

    final = _poll(
        lambda: runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=started_on, executionIdentifier=arn
        )["status"],
        lambda s: s == "Succeeded",
        budget_s=120,
        what="flow execution",
    )
    assert final == "Succeeded", f"expected the execution to succeed on its own alias, got {final!r}"

    got = _refusal(
        lambda: runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=other, executionIdentifier=arn
        )
    )
    assert got == (
        "ValidationException",
        "The Flow Alias Id in the FlowAliasIdentifier does not match the Flow Alias Id in the "
        "FlowExecutionIdentifier. Please confirm the Flow Alias Ids match when using an Arn for "
        "the FlowExecutionIdentifier.",
    ), f"unexpected refusal {got!r}"

    own = _listed(runtime, flow_id, started_on)
    assert own == [arn], f"expected its own alias to list exactly the execution, got {len(own)} rows"
    elsewhere = _listed(runtime, flow_id, other)
    assert elsewhere == [], f"expected the second alias to list no execution, got {len(elsewhere)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

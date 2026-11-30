"""start-flow-execution-unknown-input-node-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-flow-execution-unknown-input-node-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agent-runtime"]

_TERMINAL = ("Succeeded", "Failed", "TimedOut", "Aborted")

_EXECUTION_ARN = re.compile(
    r"^arn:aws[a-z-]*:bedrock:[a-z0-9-]+:(\d{12}):flow/[^/]+/alias/[^/]+/execution/[^/]+$"
)


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the time the check has left less ``reserve_s``, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_propagation(fn, codes: tuple[str, ...]):
    """Call ``fn`` until a just-created role is usable: at most 10 attempts with backoff."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _remove_flow(agent, flow_id: str) -> None:
    for alias in agent.list_flow_aliases(flowIdentifier=flow_id)["flowAliasSummaries"]:
        if alias["id"] != "TSTALIASID":
            agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias["id"])
    agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"flow {flow_id} still readable 60s after its delete")


def _passthrough() -> dict:
    """A flow whose one input node hands its document straight to its output node."""
    return {
        "nodes": [
            {"name": "Entry", "type": "Input",
             "outputs": [{"name": "document", "type": "String"}]},
            {"name": "Exit", "type": "Output",
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [
            {"name": "EntryToExit", "source": "Entry", "target": "Exit", "type": "Data",
             "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}}},
        ],
    }


def _start(runtime, flow_id: str, alias_id: str, node: str, text: str) -> dict:
    return runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": node, "nodeOutputName": "document", "content": {"document": text}}],
    )


def _execution_arns(runtime, flow_id: str, alias_id: str) -> set:
    arns, token = set(), None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = runtime.list_flow_executions(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, maxResults=10, **kwargs)
        arns.update(s["executionArn"] for s in page["flowExecutionSummaries"])
        token = page.get("nextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartFlowExecution refuses an input addressed to a node the flow does not have and starts
    no execution, while the same input addressed to the flow's input node runs to Succeeded.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_StartFlowExecution.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_name = ctx.unique_name("sim2real-flownode-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    flow_id = _retry_propagation(
        lambda: agent.create_flow(
            name=ctx.unique_name("sim2real-flownode-"), executionRoleArn=role_arn,
            definition=_passthrough(), tags={"sim2real": CHECK},
        )["id"],
        ("ValidationException", "AccessDeniedException"),
    )
    ctx.on_cleanup(_teardown(lambda f=flow_id: _remove_flow(agent, f),
                             "ResourceNotFoundException"))
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + 120
    status = agent.get_flow(flowIdentifier=flow_id)["status"]
    while status == "Preparing" or status == "NotPrepared":
        assert time.monotonic() < deadline, f"flow stayed {status!r} for 120s after PrepareFlow"
        time.sleep(2)
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
    assert status == "Prepared", f"expected the flow to prepare, got status {status!r}"
    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-flownode-live-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK},
    )["id"]

    nonce = ctx.unique_name("doc")
    try:
        accepted = _start(runtime, flow_id, alias_id, "Elsewhere", nonce)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(
            f"an input addressed to a node the flow lacks must be refused; got {accepted!r}")
    expected = (
        "ValidationException",
        "Node 'Elsewhere' is not the flow input node of the flow version being executed. "
        "Provide 'Entry'.",
    )
    assert got == expected, (
        f"an input addressed to a node the flow lacks must be refused; got {got!r}"
    )

    control_arn = _start(runtime, flow_id, alias_id, "Entry", nonce)["executionArn"]
    shape = _EXECUTION_ARN.match(control_arn)
    assert shape, "StartFlowExecution must return a flow/alias/execution ARN; got another shape"
    assert shape.group(1) == ctx.account, "the execution ARN must name the caller's own account"
    deadline = time.monotonic() + _budget(ctx, 120.0, 30.0)
    while True:
        control = runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id,
            executionIdentifier=control_arn)
        if control["status"] in _TERMINAL:
            break
        assert time.monotonic() < deadline, f"control execution still {control['status']!r}"
        time.sleep(2)
    assert control["status"] == "Succeeded", (
        f"the same input addressed to the input node must Succeed; got {control['status']!r}"
    )

    deadline = time.monotonic() + 60
    arns = _execution_arns(runtime, flow_id, alias_id)
    while control_arn not in arns:
        assert time.monotonic() < deadline, "the control execution never appeared in the listing"
        time.sleep(2)
        arns = _execution_arns(runtime, flow_id, alias_id)
    assert arns == {control_arn}, (
        f"the refused start must create no execution: the alias lists {len(arns)} execution(s), "
        f"expected only the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

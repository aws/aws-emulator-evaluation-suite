"""stop-flow-execution-after-success-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-flow-execution-after-success-rejected"
GROUP = "state-machine"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "Intake"
_EXIT = "Emit"
_PAYLOAD = "relay this sentence unchanged"
_MODEL = "us.amazon.nova-micro-v1:0"
_FLOW_ID = re.compile(r"^[0-9a-zA-Z]{10}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the call to be refused, but it succeeded with {answer!r}")


def _passthrough_definition() -> dict:
    """An input node wired straight to an output node: the flow returns its input."""
    return {
        "nodes": [
            {"name": _ENTRY, "type": "Input", "outputs": [{"name": "document", "type": "String"}]},
            {
                "name": _EXIT,
                "type": "Output",
                "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "IntakeToEmit",
                "source": _ENTRY,
                "target": _EXIT,
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
            }
        ],
    }


def _held_definition() -> dict:
    """An input node feeding a prompt node: the execution stays Running while the model answers."""
    prompt = {
        "inline": {
            "modelId": _MODEL,
            "templateType": "TEXT",
            "inferenceConfiguration": {"text": {"maxTokens": 512}},
            "templateConfiguration": {"text": {"text": "Write a long essay about {{subject}}."}},
        }
    }
    return {
        "nodes": [
            {"name": _ENTRY, "type": "Input", "outputs": [{"name": "document", "type": "String"}]},
            {
                "name": "Compose",
                "type": "Prompt",
                "configuration": {"prompt": {"sourceConfiguration": prompt}},
                "inputs": [{"name": "subject", "type": "String", "expression": "$.data"}],
                "outputs": [{"name": "modelCompletion", "type": "String"}],
            },
            {
                "name": _EXIT,
                "type": "Output",
                "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
            },
        ],
        "connections": [
            {
                "name": "IntakeToCompose",
                "source": _ENTRY,
                "target": "Compose",
                "type": "Data",
                "configuration": {"data": {"sourceOutput": "document", "targetInput": "subject"}},
            },
            {
                "name": "ComposeToEmit",
                "source": "Compose",
                "target": _EXIT,
                "type": "Data",
                "configuration": {
                    "data": {"sourceOutput": "modelCompletion", "targetInput": "document"}
                },
            },
        ],
    }


def _flow_role(ctx, iam) -> str:
    """A role Bedrock may assume for flows in this account, allowed to call one small model."""
    name = ctx.unique_name("stop-flow-done-")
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
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws(-[a-z]+)?:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"expected the role ARN to name this account and the role, got {arn!r}"
    )
    invoke = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": [
                    f"arn:aws:bedrock:{ctx.region}:{ctx.account}:inference-profile/{_MODEL}",
                    "arn:aws:bedrock:*::foundation-model/amazon.nova-micro-v1:0",
                ],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-model", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-model"),
            "NoSuchEntity",
        )
    )
    return arn


def _published_flow(ctx, agent, role_arn: str, definition: dict) -> tuple[str, str]:
    """Create, prepare and version a flow from ``definition``; return (flow id, alias id)."""
    flow_id = None
    for attempt in range(6):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("stop-flow-done-"),
                executionRoleArn=role_arn,
                definition=definition,
                tags={"purpose": CHECK},
            )["id"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2**attempt)
    assert _FLOW_ID.fullmatch(flow_id or ""), f"expected a 10-character flow id, got {flow_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
            "ResourceNotFoundException",
        )
    )
    agent.prepare_flow(flowIdentifier=flow_id)
    status = None
    for _ in range(25):
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing":
            break
        time.sleep(2)
    assert status == "Prepared", f"expected the flow to reach Prepared, last status {status!r}"

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    assert version == "1", f"expected the first version of a new flow to be '1', got {version!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_version(flowIdentifier=flow_id, flowVersion=version),
            "ResourceNotFoundException",
        )
    )
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("stop-flow-done-"),
        routingConfiguration=[{"flowVersion": version}],
    )["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
            "ResourceNotFoundException",
        )
    )
    assert _FLOW_ID.fullmatch(alias_id), f"expected a 10-character alias id, got {alias_id!r}"
    return flow_id, alias_id


def _terminal(runtime, flow_id: str, alias_id: str, execution: str) -> dict:
    """GetFlowExecution once the execution has left Running."""
    for _ in range(25):
        got = runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=execution
        )
        if got["status"] != "Running":
            return got
        time.sleep(2)
    raise AssertionError(f"execution still Running after polling; last read {got!r}")


def _execution_arn(ctx, flow_id: str, alias_id: str, name: str) -> str:
    """The ARN pattern an execution of this alias started under ``name`` must match."""
    return (
        rf"arn:aws(-[a-z]+)?:bedrock:{ctx.region}:{ctx.account}:flow/{flow_id}"
        rf"/alias/{alias_id}/execution/{re.escape(name)}"
    )


def _outputs(runtime, flow_id: str, alias_id: str, execution: str) -> list:
    """(node, document) of every flow output event the execution emitted."""
    events = runtime.list_flow_execution_events(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        executionIdentifier=execution,
        eventType="Flow",
    )["flowExecutionEvents"]
    return [
        (e["flowOutputEvent"]["nodeName"], e["flowOutputEvent"]["fields"][0]["content"]["document"])
        for e in events
        if "flowOutputEvent" in e
    ]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopFlowExecution aborts a Running execution, but one that ran to Succeeded is refused with
    ConflictException naming the Succeeded status, and keeps its status and output.
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role_arn = _flow_role(ctx, iam)

    # Legal neighbour: an execution still waiting on its model is stopped and ends Aborted.
    held_flow, held_alias = _published_flow(ctx, agent, role_arn, _held_definition())
    held_name = ctx.unique_name("held-")[:36]
    held_arn = runtime.start_flow_execution(
        flowIdentifier=held_flow,
        flowAliasIdentifier=held_alias,
        flowExecutionName=held_name,
        inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": "rivers"}}],
    )["executionArn"]
    stopped = runtime.stop_flow_execution(
        flowIdentifier=held_flow, flowAliasIdentifier=held_alias, executionIdentifier=held_arn
    )
    assert re.fullmatch(_execution_arn(ctx, held_flow, held_alias, held_name), held_arn), (
        f"expected the held execution ARN to name its flow, alias and name, got {held_arn!r}"
    )
    assert (stopped["executionArn"], stopped["status"]) == (held_arn, "Aborted"), (
        f"expected StopFlowExecution on the Running execution to report it Aborted, "
        f"got {stopped['executionArn']!r} {stopped['status']!r}"
    )
    aborted = _terminal(runtime, held_flow, held_alias, held_arn)
    assert aborted["status"] == "Aborted", (
        f"expected the stopped execution to read back Aborted, got {aborted['status']!r}"
    )

    flow_id, alias_id = _published_flow(ctx, agent, role_arn, _passthrough_definition())

    exec_name = ctx.unique_name("done-")[:36]
    started = runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        flowExecutionName=exec_name,
        inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": _PAYLOAD}}],
    )
    execution_arn = started["executionArn"]
    assert re.fullmatch(_execution_arn(ctx, flow_id, alias_id, exec_name), execution_arn), (
        f"expected the execution ARN to name its flow, alias and name {exec_name!r}, "
        f"got {execution_arn!r}"
    )

    # Positive control: the flow really ran and relayed the payload to its output node.
    done = _terminal(runtime, flow_id, alias_id, execution_arn)
    assert done["status"] == "Succeeded", (
        f"expected the pass-through execution to end Succeeded, got {done['status']!r} "
        f"with errors {done.get('errors')!r}"
    )
    outputs = _outputs(runtime, flow_id, alias_id, execution_arn)
    assert outputs == [(_EXIT, _PAYLOAD)], (
        f"expected one output event from {_EXIT!r} carrying the input payload, got {outputs!r}"
    )

    # The refusal: a finished execution is not abortable.
    code, message = _refusal(
        lambda: runtime.stop_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=execution_arn
        )
    )
    assert code == "ConflictException", (
        f"expected StopFlowExecution on a Succeeded execution to be refused with "
        f"ConflictException, got {(code, message)!r}"
    )
    assert (
        message.startswith("Flow execution ")
        and message.endswith(" is in Succeeded status and cannot be aborted.")
        and exec_name in message
    ), f"expected the refusal to name the execution and its Succeeded status, got {message!r}"

    # Effect absent: the refused stop changed neither the status, the end time nor the output.
    after = runtime.get_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=execution_arn
    )
    assert (after["status"], after["endedAt"]) == (done["status"], done["endedAt"]), (
        f"expected the execution to stay Succeeded and keep endedAt {done['endedAt']!r}, "
        f"got status {after['status']!r} endedAt {after['endedAt']!r}"
    )
    kept = _outputs(runtime, flow_id, alias_id, execution_arn)
    assert kept == [(_EXIT, _PAYLOAD)], (
        f"expected the refused stop to leave the single output event in place, got {kept!r}"
    )
    listed = runtime.list_flow_executions(flowIdentifier=flow_id, flowAliasIdentifier=alias_id)
    statuses = {s["executionArn"]: s["status"] for s in listed["flowExecutionSummaries"]}
    assert statuses == {execution_arn: "Succeeded"}, (
        f"expected ListFlowExecutions to show only this execution as Succeeded, got {statuses!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

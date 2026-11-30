"""get-flow-execution-through-sibling-alias-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flow-execution-through-sibling-alias-not-found"
GROUP = "error-semantics"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "Intake"
_EXIT = "Emit"
_RESOURCE_ID = re.compile(r"[0-9A-Z]{10}")
_VERSION = re.compile(r"[1-9][0-9]{0,4}")


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the time the check has left less ``reserve_s``, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _error(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _passthrough_definition() -> dict:
    """An input node wired straight to an output node: the run needs no model or permission."""
    return {
        "nodes": [
            {"name": _ENTRY, "type": "Input", "outputs": [{"name": "document", "type": "Object"}]},
            {
                "name": _EXIT,
                "type": "Output",
                "inputs": [{"name": "document", "type": "Object", "expression": "$.data"}],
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


def _wait_flow_gone(agent, flow_id: str) -> None:
    """Delete the flow and poll until reads report it absent."""
    try:
        agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(20):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the flow was still readable after its delete")


def _executions(runtime, flow_id: str, alias_id: str) -> set[str]:
    pages = runtime.get_paginator("list_flow_executions").paginate(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id
    )
    return {s["executionArn"] for page in pages for s in page["flowExecutionSummaries"]}


def _poll(ctx, read, settled, cap_s: float):
    """``read()`` every 2 s until ``settled`` accepts it or the check's remaining budget nears."""
    deadline = time.monotonic() + _budget(ctx, cap_s, 60.0)
    while True:
        seen = read()
        if settled(seen) or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An execution belongs to the alias it ran through: a sibling alias of the same flow and
    version neither reads it nor lists it, while its own alias still does.
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    role = ctx.unique_name("sim2real-flowscope-")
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
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real role a passthrough flow runs as",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    flow_id = None
    for attempt in range(6):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2real-flowscope-"),
                executionRoleArn=role_arn,
                definition=_passthrough_definition(),
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            # A fresh role can take a few seconds before Bedrock may pass it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _wait_flow_gone(agent, flow_id))
    assert _RESOURCE_ID.fullmatch(flow_id), (
        f"CreateFlow returned a {len(flow_id)}-character id, not 10 of [0-9A-Z]"
    )

    agent.prepare_flow(flowIdentifier=flow_id)
    state = _poll(
        ctx,
        lambda: agent.get_flow(flowIdentifier=flow_id)["status"],
        lambda st: st != "Preparing",
        120.0,
    )
    assert state == "Prepared", f"the passthrough flow settled in {state!r}, not Prepared"

    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    ctx.on_cleanup(
        _teardown(
            lambda: agent.delete_flow_version(
                flowIdentifier=flow_id, flowVersion=version, skipResourceInUseCheck=True
            ),
            "ResourceNotFoundException",
        )
    )
    assert _VERSION.fullmatch(version), (
        f"CreateFlowVersion returned version {version!r}, not a number"
    )
    aliases = {}
    for label in ("home", "sibling"):
        alias_id = agent.create_flow_alias(
            flowIdentifier=flow_id,
            name=ctx.unique_name(f"sim2real-{label}-"),
            routingConfiguration=[{"flowVersion": version}],
            tags={"sim2real": CHECK},
        )["id"]
        ctx.on_cleanup(
            _teardown(
                lambda a=alias_id: agent.delete_flow_alias(
                    flowIdentifier=flow_id, aliasIdentifier=a
                ),
                "ResourceNotFoundException",
            )
        )
        assert _RESOURCE_ID.fullmatch(alias_id), (
            f"CreateFlowAlias returned a {len(alias_id)}-character id, not 10 of [0-9A-Z]"
        )
        aliases[label] = alias_id
    home, sibling = aliases["home"], aliases["sibling"]

    execution_arn = runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=home,
        inputs=[
            {"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": {"n": 7}}}
        ],
    )["executionArn"]
    shape = re.compile(
        rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":flow/{flow_id}/alias/{home}/execution/(?P<id>[a-zA-Z0-9-]{{1,36}})"
    )
    parsed = shape.fullmatch(execution_arn)
    assert parsed, (
        f"the {len(execution_arn)}-character execution ARN is not "
        "arn:<partition>:bedrock:<region>:<account>:flow/<flow>/alias/<home>/execution/<id>"
    )
    execution_id = parsed["id"]

    done = _poll(
        ctx,
        lambda: runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=home, executionIdentifier=execution_id
        ),
        lambda seen: seen["status"] != "Running",
        240.0,
    )
    assert done["status"] == "Succeeded", (
        f"the passthrough run ended {done['status']!r} with errors {done.get('errors')!r}"
    )
    assert done.get("errors", []) == [], f"a succeeded run reported errors {done['errors']!r}"
    assert done["flowVersion"] == version, (
        f"the run reports flow version {done['flowVersion']!r}, expected {version!r}"
    )
    assert done["executionArn"] == execution_arn, (
        "GetFlowExecution answered with an ARN other than the one StartFlowExecution returned"
    )

    code, message = _error(
        lambda: runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=sibling, executionIdentifier=execution_id
        )
    )
    assert (code, message) == ("ResourceNotFoundException", "Resource not found, type: FlowExecution"), (
        f"reading the run through the sibling alias gave {code!r}: {message!r}"
    )

    under_sibling = _executions(runtime, flow_id, sibling)
    assert execution_arn not in under_sibling, (
        f"the sibling alias lists the run among its {len(under_sibling)} execution(s)"
    )
    under_home = _executions(runtime, flow_id, home)
    assert under_home == {execution_arn}, (
        f"the home alias lists {len(under_home)} execution(s), expected exactly the one run"
    )

    again = runtime.get_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=home, executionIdentifier=execution_id
    )
    assert again["status"] == "Succeeded", (
        f"the same read through the home alias now reports {again['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""stopped-flow-execution-stays-aborted-after-its-lambda-node-returns."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-flow-execution-stays-aborted-after-its-lambda-node-returns"
GROUP = "state-machine"
SERVICES = ["bedrock-agent-runtime"]

# The node function holds an input marked "hold:" this long, so a stop lands while it runs.
_HOLD_S = 20
# How long past the held function's return the stopped execution is re-read.
_SETTLE_S = 8

_HANDLER = f'''
import time


def handler(event, context):
    value = event["node"]["inputs"][0]["value"]
    if value.startswith("hold:"):
        time.sleep({_HOLD_S})
    return "echo:" + value
'''

_DENIED = (
    "Access denied when calling InvokeFunction. Check your request permissions and retry the "
    "request."
)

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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, prefix: str, principal: str, condition: dict | None) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _delete_role(iam, n), "NoSuchEntity"))
    return name, arn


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


def _delete_flow(agent, flow_id: str) -> None:
    for alias in agent.list_flow_aliases(flowIdentifier=flow_id)["flowAliasSummaries"]:
        if alias["id"] == "TSTALIASID":
            continue
        try:
            agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias["id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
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


def _definition(function_arn: str) -> dict:
    return {
        "nodes": [
            {"name": "Start", "type": "Input",
             "outputs": [{"name": "document", "type": "String"}]},
            {"name": "Hook", "type": "LambdaFunction",
             "configuration": {"lambdaFunction": {"lambdaArn": function_arn}},
             "inputs": [{"name": "codeHookInput", "type": "String", "expression": "$.data"}],
             "outputs": [{"name": "functionResponse", "type": "String"}]},
            {"name": "Finish", "type": "Output",
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [
            {"name": "StartToHook", "source": "Start", "target": "Hook", "type": "Data",
             "configuration": {"data": {"sourceOutput": "document",
                                        "targetInput": "codeHookInput"}}},
            {"name": "HookToFinish", "source": "Hook", "target": "Finish", "type": "Data",
             "configuration": {"data": {"sourceOutput": "functionResponse",
                                        "targetInput": "document"}}},
        ],
    }


def _checked_arn(arn: str, account: str) -> str:
    """Return ``arn`` once it reads as a flow execution ARN in ``account``."""
    shape = _EXECUTION_ARN.match(arn)
    assert shape, "StartFlowExecution must return a flow/alias/execution ARN; got another shape"
    assert shape.group(1) == account, "the execution ARN must name the caller's own account"
    return arn


def _start(runtime, account: str, flow_id: str, alias_id: str, text: str) -> str:
    return _checked_arn(runtime.start_flow_execution(
        flowIdentifier=flow_id,
        flowAliasIdentifier=alias_id,
        inputs=[{"nodeName": "Start", "nodeOutputName": "document",
                 "content": {"document": text}}],
    )["executionArn"], account)


def _execution(runtime, flow_id: str, alias_id: str, arn: str) -> dict:
    return runtime.get_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn
    )


def _await_terminal(ctx, runtime, flow_id: str, alias_id: str, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 180.0, 30.0)
    while True:
        got = _execution(runtime, flow_id, alias_id, arn)
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {got['status']!r} when its wait ran out")
        time.sleep(2)


def _failures(runtime, flow_id: str, alias_id: str, arn: str) -> list:
    """The error codes and messages of the failure events on the execution's first pages."""
    found = []
    for kind in ("Flow", "Node"):
        page = runtime.list_flow_execution_events(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn,
            eventType=kind, maxResults=10,
        )
        for event in page["flowExecutionEvents"]:
            for key in ("flowFailureEvent", "nodeFailureEvent"):
                if key in event:
                    found.append((event[key]["errorCode"], event[key]["errorMessage"]))
    return found


def _outputs(runtime, flow_id: str, alias_id: str, arn: str) -> list:
    """Every flowOutputEvent document the execution recorded, across all pages."""
    found, token = [], None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = runtime.list_flow_execution_events(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn,
            eventType="Flow", maxResults=10, **kwargs,
        )
        for event in page["flowExecutionEvents"]:
            if "flowOutputEvent" in event:
                found.extend(f["content"]["document"] for f in event["flowOutputEvent"]["fields"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A flow execution stopped while its Lambda node runs reads back Aborted and stays Aborted,
    with no flow output, after the node's function returns; its twin run to completion Succeeds.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/flows-nodes.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    _, fn_role_arn = _make_role(ctx, iam, "sim2real-flowhook-fn-", "lambda.amazonaws.com", None)
    fn_name = ctx.unique_name("sim2real-flowhook-")
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    code = _zip_handler()
    fn_arn = _retry_propagation(
        lambda: lam.create_function(
            FunctionName=fn_name, Runtime="python3.13", Role=fn_role_arn,
            Handler="index.handler", Code={"ZipFile": code}, Timeout=_HOLD_S + 30,
            MemorySize=128, Tags={"sim2real": CHECK},
        )["FunctionArn"],
        ("InvalidParameterValueException",),
    )
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    flow_role_name, flow_role_arn = _make_role(
        ctx, iam, "sim2real-flowhook-flow-", "bedrock.amazonaws.com",
        {"StringEquals": {"aws:SourceAccount": ctx.account}},
    )
    iam.put_role_policy(
        RoleName=flow_role_name, PolicyName="invoke-hook",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": [fn_arn, f"{fn_arn}:*"]}]}),
    )

    flow = _retry_propagation(
        lambda: agent.create_flow(
            name=ctx.unique_name("sim2real-flowhook-"), executionRoleArn=flow_role_arn,
            definition=_definition(fn_arn), tags={"sim2real": CHECK},
        ),
        ("ValidationException", "AccessDeniedException"),
    )
    flow_id = flow["id"]
    ctx.on_cleanup(_teardown(lambda f=flow_id: _delete_flow(agent, f),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn_name, StatementId="bedrock-flow-invoke",
        Action="lambda:InvokeFunction", Principal="bedrock.amazonaws.com",
        SourceAccount=ctx.account, SourceArn=flow["arn"],
    )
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
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-flowhook-live-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK},
    )["id"]

    nonce = ctx.unique_name("n")
    # The flow role's grant is its first use here: an invoke the role cannot make yet is retried.
    delay = 2.0
    for attempt in range(6):
        control_arn = _start(runtime, ctx.account, flow_id, alias_id, f"go:{nonce}")
        control = _await_terminal(ctx, runtime, flow_id, alias_id, control_arn)
        failures = _failures(runtime, flow_id, alias_id, control_arn)
        if control["status"] != "Failed" or (_DENIED not in [m for _, m in failures]) \
                or attempt == 5:
            break
        time.sleep(delay)
        delay *= 2
    assert control["status"] == "Succeeded", (
        f"the unheld twin execution must Succeed; got {control['status']!r} "
        f"with failure events {failures!r}"
    )
    control_out = _outputs(runtime, flow_id, alias_id, control_arn)
    assert control_out == [f"echo:go:{nonce}"], (
        f"the twin's flow output must be the function's echo of its input; got {control_out!r}"
    )

    held_arn = _start(runtime, ctx.account, flow_id, alias_id, f"hold:{nonce}")
    held_started = time.monotonic()
    stopped = runtime.stop_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=held_arn)
    assert stopped["status"] == "Aborted", (
        f"StopFlowExecution on a running execution must answer Aborted; got {stopped['status']!r}"
    )
    assert stopped["executionArn"] == held_arn, (
        "StopFlowExecution must name the execution it stopped; got a different executionArn"
    )
    first = _await_terminal(ctx, runtime, flow_id, alias_id, held_arn)
    assert first["status"] == "Aborted", (
        f"GetFlowExecution must read Aborted after the stop; got {first['status']!r}"
    )

    # Re-read until the held function has returned and then some, so a target that lets the
    # node's late answer finish the run is seen to do so.
    reads = []
    while time.monotonic() - held_started < _HOLD_S + _SETTLE_S:
        reads.append(_execution(runtime, flow_id, alias_id, held_arn)["status"])
        time.sleep(2)
    reads.append(_execution(runtime, flow_id, alias_id, held_arn)["status"])
    assert set(reads) == {"Aborted"}, (
        f"the stopped execution must stay Aborted after its node function returns; "
        f"reads were {reads!r}"
    )
    held_out = _outputs(runtime, flow_id, alias_id, held_arn)
    assert held_out == [], f"a stopped execution must record no flow output; got {held_out!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

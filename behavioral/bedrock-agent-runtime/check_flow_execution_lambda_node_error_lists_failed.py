"""flow-execution-lambda-node-error-lists-failed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-execution-lambda-node-error-lists-failed"
GROUP = "flow-execution-failure"
SERVICES = ["bedrock-agent-runtime"]

_NODE = "ShoutNode"
_HANDLER = '''
def handler(event, context):
    value = event["node"]["inputs"][0]["value"]
    if value == "explode":
        raise ValueError("word rejected by the shout node")
    return value.upper()
'''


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("shout.py", source)
    return buf.getvalue()


def _role(ctx, iam, principal: str, condition: dict | None) -> tuple[str, str]:
    """A role ``principal`` may assume, deleted with its inline policies at cleanup."""
    name = ctx.unique_name("sim2real-flowfail-")
    stmt = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [stmt]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    return name, arn


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """The node's function; the first create retries while the new role propagates."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="shout.handler",
                Code={"ZipFile": _zip(_HANDLER)},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _definition(function_arn: str) -> dict:
    return {
        "nodes": [
            {"name": "Start", "type": "Input",
             "outputs": [{"name": "document", "type": "String"}]},
            {"name": _NODE, "type": "LambdaFunction",
             "configuration": {"lambdaFunction": {"lambdaArn": function_arn}},
             "inputs": [{"name": "word", "type": "String", "expression": "$.data"}],
             "outputs": [{"name": "functionResponse", "type": "String"}]},
            {"name": "End", "type": "Output",
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [
            {"name": "StartToShout", "source": "Start", "target": _NODE, "type": "Data",
             "configuration": {"data": {"sourceOutput": "document", "targetInput": "word"}}},
            {"name": "ShoutToEnd", "source": _NODE, "target": "End", "type": "Data",
             "configuration": {"data": {"sourceOutput": "functionResponse",
                                        "targetInput": "document"}}},
        ],
    }


def _create_prepared_flow(ctx, agent, role_arn: str, function_arn: str) -> str:
    """A prepared flow; the create retries while the new flow role propagates."""
    name = ctx.unique_name("sim2real-flowfail-")
    for attempt in range(10):
        try:
            flow_id = agent.create_flow(
                name=name, executionRoleArn=role_arn, definition=_definition(function_arn),
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True),
        "ResourceNotFoundException"))
    agent.prepare_flow(flowIdentifier=flow_id)
    status = _poll(lambda: agent.get_flow(flowIdentifier=flow_id)["status"],
                   lambda s: s != "Preparing", 120.0, ctx)
    assert status == "Prepared", f"flow should prepare, got status {status!r}"
    return flow_id


def _poll(read, done, budget_s: float, ctx):
    """Read until ``done(value)``; raises when the budget or the check's time runs out."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, max(left - 60.0, 10.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stop_if_running(rt, flow_id: str, alias: str, arn: str) -> None:
    status = rt.get_flow_execution(flowIdentifier=flow_id, flowAliasIdentifier=alias,
                                   executionIdentifier=arn)["status"]
    if status == "Running":
        rt.stop_flow_execution(flowIdentifier=flow_id, flowAliasIdentifier=alias,
                               executionIdentifier=arn)


def _listed_statuses(rt, flow_id: str, alias: str) -> dict:
    statuses = {}
    kwargs = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias}
    while True:
        page = rt.list_flow_executions(**kwargs)
        for summary in page["flowExecutionSummaries"]:
            statuses[summary["executionArn"]] = summary["status"]
        if not page.get("nextToken"):
            return statuses
        kwargs["nextToken"] = page["nextToken"]


def _flow_events(rt, flow_id: str, alias: str, arn: str, event_type: str = "Flow") -> list:
    """Every event of ``event_type`` the execution recorded, across all pages."""
    events = []
    kwargs = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias,
              "executionIdentifier": arn, "eventType": event_type}
    while True:
        page = rt.list_flow_execution_events(**kwargs)
        events.extend(page["flowExecutionEvents"])
        if not page.get("nextToken"):
            return events
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An execution whose Lambda node raises ends Failed and is listed Failed, with the node's
    error and no flow output, while a twin execution of the same flow succeeds with the output.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    agent = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")

    fn_name = ctx.unique_name("sim2real-flowfail-fn-")
    planned_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    _, fn_role_arn = _role(ctx, iam, "lambda.amazonaws.com", None)
    flow_role_name, flow_role_arn = _role(
        ctx, iam, "bedrock.amazonaws.com",
        {"StringEquals": {"aws:SourceAccount": ctx.account}},
    )
    # The flows role invokes the node's function, so it is granted before the function exists.
    iam.put_role_policy(
        RoleName=flow_role_name, PolicyName="invoke-node",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": planned_arn}]}),
    )
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    function_arn = _create_function(ctx, lam, fn_name, fn_role_arn)
    flow_id = _create_prepared_flow(ctx, agent, flow_role_arn, function_arn)
    alias = "TSTALIASID"

    arns = {}
    for word in ("lantern", "explode"):
        arn = rt.start_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias,
            flowExecutionName=ctx.unique_name("x-"),
            inputs=[{"nodeName": "Start", "nodeOutputName": "document",
                     "content": {"document": word}}],
        )["executionArn"]
        ctx.on_cleanup(lambda a=arn: _stop_if_running(rt, flow_id, alias, a))
        arns[word] = arn

    final = {}
    for word, arn in arns.items():
        final[word] = _poll(
            lambda a=arn: rt.get_flow_execution(flowIdentifier=flow_id,
                                                flowAliasIdentifier=alias,
                                                executionIdentifier=a),
            lambda r: r["status"] != "Running", 300.0, ctx)

    ok, bad = final["lantern"], final["explode"]
    assert ok["status"] == "Succeeded", f"control execution should succeed, got {ok['status']!r}"
    assert bad["status"] == "Failed", (
        f"execution whose Lambda node raised should end Failed, got {bad['status']!r}"
    )

    want = {arns["lantern"]: "Succeeded", arns["explode"]: "Failed"}
    listed = _poll(lambda: _listed_statuses(rt, flow_id, alias),
                   lambda got: all(got.get(a) == s for a, s in want.items()), 60.0, ctx)
    assert {a: listed[a] for a in want} == want, (
        f"listed statuses {[listed.get(a) for a in want]!r}, want {list(want.values())!r}"
    )

    ok_events = _flow_events(rt, flow_id, alias, arns["lantern"])
    outputs = [e["flowOutputEvent"] for e in ok_events if "flowOutputEvent" in e]
    assert [o["fields"][0]["content"]["document"] for o in outputs] == ["LANTERN"], (
        f"control should emit the function's upper-cased word once: {ok_events!r}"
    )

    bad_events = _flow_events(rt, flow_id, alias, arns["explode"])
    assert not [e for e in bad_events if "flowOutputEvent" in e], (
        f"a failed execution should emit no flow output: {bad_events!r}"
    )
    failures = [
        (e["flowFailureEvent"]["errorCode"], e["flowFailureEvent"]["errorMessage"])
        for e in bad_events if "flowFailureEvent" in e
    ]
    assert failures == [("DEPENDENCY_FAILED", f"Node {_NODE} execution failed")], (
        f"failed execution should carry one flow failure event naming the node: {failures!r}"
    )
    node_events = _flow_events(rt, flow_id, alias, arns["explode"], "Node")
    node_failures = [e["nodeFailureEvent"] for e in node_events if "nodeFailureEvent" in e]
    assert [(f["nodeName"], f["errorCode"]) for f in node_failures] == [
        (_NODE, "DEPENDENCY_FAILED")
    ], f"the raising node should report one DEPENDENCY_FAILED event: {node_failures!r}"
    assert function_arn in node_failures[0]["errorMessage"], (
        "the node failure message should name the node's Lambda function, got "
        f"{node_failures[0]['errorMessage']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

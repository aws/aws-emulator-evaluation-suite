"""list-flow-executions-lists-each-started-execution-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-flow-executions-lists-each-started-execution-once"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_ENTRY = "Source"
_EXIT = "Sink"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListFlowExecutions on an alias, walked one summary per page, lists each execution started
    just before exactly once, with the alias, version and terminal status GetFlowExecution reports."""
    iam = ctx.client("iam")
    build = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")
    role_name = ctx.unique_name("sim2real-lfe-role-")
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
            "name": "SourceToSink", "source": _ENTRY, "target": _EXIT, "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
        }],
    }
    flow_id = _until_role_usable(lambda: build.create_flow(
        name=ctx.unique_name("sim2real-lfe-flow-"), executionRoleArn=role_arn,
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
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-lfe-alias-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: build.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id),
        "ResourceNotFoundException"))

    started = []
    for text in ("first parcel", "second parcel"):
        arn = _until_role_usable(lambda t=text: rt.start_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id,
            inputs=[{"nodeName": _ENTRY, "nodeOutputName": "document", "content": {"document": t}}],
        ))["executionArn"]
        started.append(arn)

    reported = {}
    for arn in started:
        got = _wait_for(lambda a=arn: rt.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=a),
            lambda r: r["status"] in _TERMINAL, "a terminal execution status")
        assert got["status"] == "Succeeded", f"a pass-through execution must succeed, got {got['status']!r}"
        reported[arn] = got

    def walk():
        seen, token = [], None
        for _ in range(20):
            kwargs = {"nextToken": token} if token else {}
            page = rt.list_flow_executions(
                flowIdentifier=flow_id, flowAliasIdentifier=alias_id, maxResults=1, **kwargs)
            assert len(page["flowExecutionSummaries"]) <= 1, (
                f"maxResults=1 returned {len(page['flowExecutionSummaries'])} summaries")
            seen.extend(page["flowExecutionSummaries"])
            token = page.get("nextToken")
            if not token:
                return seen
        raise AssertionError(f"still paging after 20 one-summary pages; {len(seen)} summaries so far")

    # The flow is the check's own, so every execution under its alias is one the check started.
    listed = _wait_for(walk, lambda s: {x["executionArn"] for x in s} >= set(started),
                       "both started executions listed")
    arns = [x["executionArn"] for x in listed]
    assert sorted(arns) == sorted(started), (
        f"expected exactly the {len(started)} started executions, each once; listed {len(arns)} "
        f"with {len(set(arns))} distinct, {len(set(arns) & set(started))} of them ours")

    for summary in listed:
        detail = reported[summary["executionArn"]]
        observed = (summary["flowAliasIdentifier"], summary["flowVersion"], summary["status"])
        want = (detail["flowAliasIdentifier"], detail["flowVersion"], detail["status"])
        assert observed == want, f"summary (alias, version, status) {observed!r} != GetFlowExecution {want!r}"
        assert summary["flowVersion"] == version, (
            f"the alias routes to version {version!r}, summary says {summary['flowVersion']!r}")
        assert summary["createdAt"] <= summary["endedAt"], (
            f"an execution cannot end before it starts: {summary['createdAt']!r} > {summary['endedAt']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

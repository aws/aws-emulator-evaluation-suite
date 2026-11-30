"""list-flow-executions-reports-stopped-execution-as-aborted."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-flow-executions-reports-stopped-execution-as-aborted"
GROUP = "flow-executions"
SERVICES = ["bedrock-agent-runtime"]

_BASE_MODEL = "amazon.nova-micro-v1:0"
_GEO_PREFIX = {"us": "us", "ca": "us", "eu": "eu", "ap": "apac"}


def _profile_id(region: str) -> str:
    """The cross-Region inference profile that serves the base model from ``region``."""
    return f"{_GEO_PREFIX[region.split('-')[0]]}.{_BASE_MODEL}"


def _ignore_missing(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchEntity", "ResourceNotFoundException"):
            raise


def _make_role(ctx, iam, profile: str) -> str:
    """A role Bedrock Flows may assume to call the one model the prompt node uses."""
    name = ctx.unique_name("sim2real-flowlist-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: iam.delete_role(RoleName=name)))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel", "bedrock:GetInferenceProfile"],
            "Resource": [
                f"arn:aws:bedrock:{ctx.region}:{ctx.account}:inference-profile/{profile}",
                f"arn:aws:bedrock:*::foundation-model/{_BASE_MODEL}",
            ],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-model", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-model")))
    return arn


def _definition(profile: str) -> dict:
    """Input -> Prompt(the input text is the whole prompt) -> Output."""
    return {
        "nodes": [
            {"name": "Start", "type": "Input",
             "outputs": [{"name": "document", "type": "String"}]},
            {"name": "Ask", "type": "Prompt",
             "configuration": {"prompt": {"sourceConfiguration": {"inline": {
                 "modelId": profile,
                 "templateType": "TEXT",
                 "inferenceConfiguration": {"text": {"maxTokens": 4096, "temperature": 0.2}},
                 "templateConfiguration": {"text": {"text": "{{request}}"}},
             }}}},
             "inputs": [{"name": "request", "type": "String", "expression": "$.data"}],
             "outputs": [{"name": "modelCompletion", "type": "String"}]},
            {"name": "Finish", "type": "Output",
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [
            {"name": "StartToAsk", "source": "Start", "target": "Ask", "type": "Data",
             "configuration": {"data": {"sourceOutput": "document", "targetInput": "request"}}},
            {"name": "AskToFinish", "source": "Ask", "target": "Finish", "type": "Data",
             "configuration": {"data": {"sourceOutput": "modelCompletion",
                                        "targetInput": "document"}}},
        ],
    }


def _create_flow(ctx, agent, role_arn: str, profile: str) -> str:
    """Create the flow, retrying only while the new role propagates to Bedrock."""
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(
                name=ctx.unique_name("sim2real-flowlist-"),
                executionRoleArn=role_arn,
                definition=_definition(profile),
                tags={"sim2real": CHECK},
            )["id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ValidationException") \
                    and attempt < 7:
                time.sleep(2 ** min(attempt, 3))
                continue
            raise
        ctx.on_cleanup(lambda: _ignore_missing(
            lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)))
        return flow_id
    raise AssertionError("create_flow never returned")


def _wait_prepared(agent, flow_id: str) -> None:
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status in ("Prepared", "Failed"):
            break
        time.sleep(2)
    assert status == "Prepared", f"the flow should reach Prepared, it is {status!r}"


def _await_model_access(runtime, flow_id: str) -> None:
    """Invoke the draft flow until the role's new model permission has propagated.

    A refusal arrives inside the response stream; only that refusal is retried, a bounded number
    of times with backoff.
    """
    request = [{"nodeName": "Start", "nodeOutputName": "document",
                "content": {"document": "Reply with exactly one word: ready"}}]
    for attempt in range(8):
        try:
            stream = runtime.invoke_flow(
                flowIdentifier=flow_id, flowAliasIdentifier="TSTALIASID", inputs=request)
            reasons = [ev["flowCompletionEvent"]["completionReason"]
                       for ev in stream["responseStream"] if "flowCompletionEvent" in ev]
        except ClientError as exc:
            if exc.response["Error"]["Code"].lower() in ("dependencyfailedexception",
                                                          "accessdeniedexception") \
                    and attempt < 7:
                time.sleep(2 ** min(attempt, 4))
                continue
            raise
        assert reasons == ["SUCCESS"], f"the draft flow completed with {reasons!r}"
        return
    raise AssertionError("the draft flow never completed")


def _settle(runtime, flow_id: str, alias_id: str, arn: str) -> dict:
    """GetFlowExecution once the execution has left Running."""
    deadline = time.monotonic() + 180
    while True:
        got = runtime.get_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=arn)
        if got["status"] != "Running":
            return got
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still Running after 180 s")
        time.sleep(2)


def _listed(runtime, flow_id: str, alias_id: str) -> dict:
    """Every execution summary of the alias, keyed by execution ARN, across all pages."""
    found: dict = {}
    kwargs = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias_id, "maxResults": 10}
    while True:
        page = runtime.list_flow_executions(**kwargs)
        for summary in page["flowExecutionSummaries"]:
            found[summary["executionArn"]] = summary
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListFlowExecutions reports a stopped execution as Aborted and a completed twin as
    Succeeded, each summary agreeing with its GetFlowExecution read.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListFlowExecutions.html
    """
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    iam = ctx.client("iam")
    profile = _profile_id(ctx.region)

    role_arn = _make_role(ctx, iam, profile)
    flow_id = _create_flow(ctx, agent, role_arn, profile)
    _wait_prepared(agent, flow_id)
    _await_model_access(runtime, flow_id)
    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id,
        name=ctx.unique_name("sim2real-flowlist-"),
        routingConfiguration=[{"flowVersion": version}],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id)))

    def start(name: str, text: str) -> str:
        return runtime.start_flow_execution(
            flowIdentifier=flow_id, flowAliasIdentifier=alias_id, flowExecutionName=name,
            inputs=[{"nodeName": "Start", "nodeOutputName": "document",
                     "content": {"document": text}}],
        )["executionArn"]

    stopped_name = f"halt-{uuid.uuid4().hex[:12]}"
    stopped_arn = start(stopped_name, "Write a 2500-word history of lighthouse engineering, "
                                      "with a heading for every century since 1600.")
    halted = runtime.stop_flow_execution(
        flowIdentifier=flow_id, flowAliasIdentifier=alias_id, executionIdentifier=stopped_arn)
    assert halted["status"] == "Aborted", (
        f"StopFlowExecution on a running execution answered {halted['status']!r}, not 'Aborted'")

    done_name = f"done-{uuid.uuid4().hex[:12]}"
    done_arn = start(done_name, "Reply with exactly one word: ready")
    done = _settle(runtime, flow_id, alias_id, done_arn)
    assert done["status"] == "Succeeded", (
        f"the uninterrupted execution ended {done['status']!r}, expected 'Succeeded'; "
        f"errors {done.get('errors')!r}")
    aborted = _settle(runtime, flow_id, alias_id, stopped_arn)
    assert aborted["status"] == "Aborted", (
        f"GetFlowExecution read the stopped execution as {aborted['status']!r}, not 'Aborted'")

    deadline = time.monotonic() + 60
    while True:
        listed = _listed(runtime, flow_id, alias_id)
        if {stopped_arn, done_arn} <= set(listed):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListFlowExecutions never listed both executions; it holds {len(listed)} "
                f"summaries, stopped present={stopped_arn in listed}, done present="
                f"{done_arn in listed}")
        time.sleep(2)

    assert set(listed) == {stopped_arn, done_arn}, (
        f"the new alias should list exactly the two executions started on it, it lists "
        f"{len(listed)}")
    for arn, name, want in ((stopped_arn, stopped_name, "Aborted"),
                            (done_arn, done_name, "Succeeded")):
        summary = listed[arn]
        assert arn.endswith(f"/alias/{alias_id}/execution/{name}"), (
            f"the execution ARN should end with the alias and the name {name!r}")
        assert summary["status"] == want, (
            f"ListFlowExecutions reports execution {name!r} as {summary['status']!r}, "
            f"expected {want!r}")
        assert summary["flowIdentifier"] == flow_id and summary["flowAliasIdentifier"] == alias_id, (
            "the summary should name the flow and the alias the execution ran on")
        assert summary["flowVersion"] == version, (
            f"summary flowVersion {summary['flowVersion']!r}, expected the alias's {version!r}")
        assert "endedAt" in summary, f"a terminal {want} execution should carry endedAt"
        assert summary["createdAt"] <= summary["endedAt"], (
            f"execution {name!r} ended at {summary['endedAt']!r}, before it was created at "
            f"{summary['createdAt']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

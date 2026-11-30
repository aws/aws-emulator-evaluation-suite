"""start-flow-execution-reused-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-flow-execution-reused-name-rejected"
GROUP = "flow-executions"
SERVICES = ["bedrock-agent-runtime"]


def _gone_ok(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchEntity", "ResourceNotFoundException"):
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _echo_flow(ctx, agent, iam) -> str:
    """A prepared Input -> Output flow, run by a role the check owns."""
    role = ctx.unique_name("sim2real-flowname-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role)))
    iam.put_role_policy(RoleName=role, PolicyName="read-flow", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "bedrock:GetFlow",
            "Resource": f"arn:aws:bedrock:{ctx.region}:{ctx.account}:flow/*"}]}))
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-flow")))

    definition = {
        "nodes": [
            {"name": "Entry", "type": "Input",
             "outputs": [{"name": "document", "type": "String"}]},
            {"name": "Exit", "type": "Output",
             "inputs": [{"name": "document", "type": "String", "expression": "$.data"}]},
        ],
        "connections": [{
            "name": "EntryToExit", "source": "Entry", "target": "Exit", "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}}}],
    }
    for attempt in range(8):
        try:
            flow_id = agent.create_flow(name=ctx.unique_name("sim2real-flowname-"),
                                        executionRoleArn=role_arn, definition=definition,
                                        tags={"sim2real": CHECK})["id"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ValidationException") \
                    and attempt < 7:
                time.sleep(2 ** min(attempt, 3))
                continue
            raise
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: agent.delete_flow(flowIdentifier=flow_id, skipResourceInUseCheck=True)))
    agent.prepare_flow(flowIdentifier=flow_id)
    deadline = time.monotonic() + 120
    while True:
        status = agent.get_flow(flowIdentifier=flow_id)["status"]
        if status != "Preparing":
            break
        assert time.monotonic() < deadline, "the flow was still Preparing after 120 s"
        time.sleep(2)
    assert status == "Prepared", f"the flow should be Prepared, it is {status!r}"
    return flow_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartFlowExecution refuses a name an execution of the alias already holds with
    ConflictException, worded by whether the input matches, and leaves that execution untouched.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_StartFlowExecution.html
    """
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    flow_id = _echo_flow(ctx, agent, ctx.client("iam"))
    version = agent.create_flow_version(flowIdentifier=flow_id)["version"]
    alias_id = agent.create_flow_alias(
        flowIdentifier=flow_id, name=ctx.unique_name("sim2real-flowname-"),
        routingConfiguration=[{"flowVersion": version}], tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: agent.delete_flow_alias(flowIdentifier=flow_id, aliasIdentifier=alias_id)))
    ids = {"flowIdentifier": flow_id, "flowAliasIdentifier": alias_id}

    def start(name: str, text: str):
        return lambda: runtime.start_flow_execution(
            **ids, flowExecutionName=name,
            inputs=[{"nodeName": "Entry", "nodeOutputName": "document",
                     "content": {"document": text}}])["executionArn"]

    def finished(arn: str) -> dict:
        deadline = time.monotonic() + 120
        while True:
            got = runtime.get_flow_execution(**ids, executionIdentifier=arn)
            if got["status"] != "Running":
                break
            assert time.monotonic() < deadline, "the execution was still Running after 120 s"
            time.sleep(2)
        return got

    name = f"once-{uuid.uuid4().hex[:16]}"
    first_text = f"first-{uuid.uuid4().hex}"
    first_arn = start(name, first_text)()
    before = finished(first_arn)
    assert before["status"] == "Succeeded", (
        f"the first execution ended {before['status']!r}, expected 'Succeeded'")

    code, message = _refusal(start(name, first_text))
    same_head = ("Couldn't perform StartFlowExecution operation because there already exists an "
                 "execution with id ")
    assert (code == "ConflictException" and message.startswith(same_head)
            and message.endswith(".") and "doesn't match the input" not in message), (
        f"reusing the execution name with the same input gave {code!r}: {message!r}")

    code, message = _refusal(start(name, f"second-{uuid.uuid4().hex}"))
    other_head = ("Couldn't perform StartFlowExecution operation because there already exists "
                  "execution with id ")
    other_tail = (" and the existing execution's input doesn't match the input provided in the "
                  "current request.")
    assert (code == "ConflictException" and message.startswith(other_head)
            and message.endswith(other_tail)), (
        f"reusing the execution name with another input gave {code!r}: {message!r}")

    after = runtime.get_flow_execution(**ids, executionIdentifier=first_arn)
    assert (after["status"], after["startedAt"], after.get("endedAt")) == (
        before["status"], before["startedAt"], before.get("endedAt")), (
        f"the refused start changed the existing execution: {before['status']!r} -> "
        f"{after['status']!r}, startedAt {before['startedAt']!r} -> {after['startedAt']!r}")
    events = runtime.list_flow_execution_events(
        **ids, executionIdentifier=first_arn, eventType="Flow")["flowExecutionEvents"]
    inputs = [field["content"]["document"] for ev in events if "flowInputEvent" in ev
              for field in ev["flowInputEvent"]["fields"]]
    assert inputs == [first_text], (
        f"the execution's recorded input should still be only the first request, got {inputs!r}")

    other = f"{name}-b"
    other_arn = start(other, f"third-{uuid.uuid4().hex}")()
    assert other_arn != first_arn and other_arn.endswith(f"/execution/{other}"), (
        "a fresh name should start a distinct execution named after it")
    assert finished(other_arn)["status"] == "Succeeded", "the fresh execution did not succeed"

    deadline = time.monotonic() + 60
    while True:
        page = runtime.list_flow_executions(**ids, maxResults=10)
        listed = sorted(s["executionArn"] for s in page["flowExecutionSummaries"])
        if listed == sorted([first_arn, other_arn]) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == sorted([first_arn, other_arn]), (
        f"the alias should hold exactly the two started executions, it lists {len(listed)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

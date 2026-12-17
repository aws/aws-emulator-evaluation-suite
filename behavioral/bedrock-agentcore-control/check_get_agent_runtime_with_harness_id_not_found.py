"""get-agent-runtime-with-harness-id-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-agent-runtime-with-harness-id-not-found"
GROUP = "identity"
SERVICES = ["bedrock-agentcore-control"]

_BUSY = ("CREATING", "UPDATING", "DELETING")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _wait_for(read, done, *, budget_s, pause_s=2.0):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal state within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)


def _alnum_name(ctx, stem, limit):
    raw = ctx.unique_name(stem)
    kept = "".join(ch if ch.isalnum() else "_" for ch in raw)
    return kept[:limit]


def _execution_role(ctx):
    """A role the AgentCore service may assume, carrying only a log-writing inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hrn-exec-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps(logs_policy))
    ctx.on_cleanup(
        _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"), "NoSuchEntity")
    )
    return arn


def _gone_ok(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _create_harness(ac, name, role_arn):
    """CreateHarness, retried while a just-created role is not yet assumable (bounded)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ac.create_harness(
                harnessName=name,
                executionRoleArn=role_arn,
                memory={"disabled": {}},
                tags={"sim2real": CHECK},
            )["harness"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _remove_harness(ac, harness_id):
    """Delete the harness once it is out of a busy state, then wait until it reads not-found."""
    deadline = time.monotonic() + 420
    sent = False
    while True:
        try:
            status = ac.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in _BUSY:
            ac.delete_harness(harnessId=harness_id)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still present ({status}) after teardown budget")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A harness id is not an agent runtime id: GetAgentRuntime refuses it as not found,
    while the runtime id the harness reports as its environment resolves to that runtime.
    """
    ac = ctx.client("bedrock-agentcore-control")
    role_arn = _execution_role(ctx)

    name = _alnum_name(ctx, "sim2real_hrn_", 40)
    created = _create_harness(ac, name, role_arn)
    harness_id = created["harnessId"]
    ctx.on_cleanup(lambda hid=harness_id: _remove_harness(ac, hid))

    ready = _wait_for(
        lambda: ac.get_harness(harnessId=harness_id)["harness"],
        lambda h: h["status"] not in _BUSY,
        budget_s=600,
    )
    assert ready["status"] == "READY", f"harness settled in {ready['status']!r}, expected READY"

    runtime_env = ready["environment"]["agentCoreRuntimeEnvironment"]
    runtime_id = runtime_env["agentRuntimeId"]
    assert runtime_id != harness_id, (
        f"the harness reports its own id as its runtime id ({len(runtime_id)} chars); expected a distinct id"
    )

    # Positive control: the runtime the harness runs on is readable by its own id.
    runtime = ac.get_agent_runtime(agentRuntimeId=runtime_id)
    assert runtime["agentRuntimeId"] == runtime_id, (
        f"GetAgentRuntime answered for a different runtime ({len(runtime['agentRuntimeId'])}-char id)"
    )
    assert runtime["agentRuntimeArn"] == runtime_env["agentRuntimeArn"], (
        "the runtime ARN GetAgentRuntime returned differs from the one the harness reports"
    )

    # The message names the requested id and the caller between a fixed lead and tail.
    code, message = _refusal(lambda: ac.get_agent_runtime(agentRuntimeId=harness_id))
    assert code == "ResourceNotFoundException", f"GetAgentRuntime with the harness id answered {code!r}"
    assert message.startswith("Agent with agentId: ") and message.endswith(
        ", and version: null not found!"
    ), f"GetAgentRuntime with the harness id answered the message {message!r}"

    # The refused read changed nothing: the harness itself is still READY.
    again = ac.get_harness(harnessId=harness_id)["harness"]
    assert again["status"] == "READY", f"harness moved to {again['status']!r} after the refused read"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

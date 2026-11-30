"""invoke-harness-final-tool-use-message-rejected-in-stream."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-harness-final-tool-use-message-rejected-in-stream"
GROUP = "event-stream"
SERVICES = ["bedrock-agentcore"]

# A cross-Region inference profile: the bare model id has no on-demand throughput in this Region.
_MODEL_ID = "us.amazon.nova-micro-v1:0"
_BUSY = ("CREATING", "UPDATING", "DELETING")


def _execution_role(ctx, iam) -> str:
    """A role the harness assumes, allowed to call the model and write its runtime logs."""
    name = ctx.unique_name("sim2real-htooluse-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                "Resource": [
                    "arn:aws:bedrock:*::foundation-model/*",
                    f"arn:aws:bedrock:*:{ctx.account}:inference-profile/*",
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup", "logs:DescribeLogStreams",
                    "logs:CreateLogStream", "logs:PutLogEvents",
                ],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/runtimes/*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "bedrock-agentcore:GetWorkloadAccessToken",
                    "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
                    "bedrock-agentcore:CreateEvent", "bedrock-agentcore:GetEvent",
                    "bedrock-agentcore:ListEvents", "bedrock-agentcore:DeleteEvent",
                    "bedrock-agentcore:RetrieveMemoryRecords",
                ],
                "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="harness-run", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="harness-run"), "NoSuchEntity"))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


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


def _harness_status(control, harness_id):
    """The harness status, or None once GetHarness answers not-found."""
    try:
        return control.get_harness(harnessId=harness_id)["harness"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_harness(control, harness_id, budget_s: float = 600.0) -> None:
    """Delete the harness once it is settled and wait until GetHarness no longer finds it."""
    deadline = time.monotonic() + budget_s
    requested = False
    status = _harness_status(control, harness_id)
    while status is not None:
        if not requested and status not in _BUSY:
            try:
                control.delete_harness(harnessId=harness_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still {status!r} after {budget_s}s of teardown")
        time.sleep(2)
        status = _harness_status(control, harness_id)


def _ready_harness(ctx, control, role_arn: str) -> str:
    """Create a harness on the role, retrying while the new role propagates, and wait for READY."""
    name = ctx.unique_name("sim2realhtooluse").replace("-", "_")[:40]
    harness = None
    for attempt in range(10):
        try:
            harness = control.create_harness(
                harnessName=name,
                executionRoleArn=role_arn,
                model={"bedrockModelConfig": {"modelId": _MODEL_ID}},
                tags={"sim2real": CHECK},
            )["harness"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    harness_id = harness["harnessId"]
    ctx.on_cleanup(lambda hid=harness_id: _remove_harness(control, hid))
    deadline = time.monotonic() + 480.0
    status = _harness_status(control, harness_id)
    while status != "READY":
        assert status is not None and not status.endswith("_FAILED"), (
            f"harness left CREATING as {status!r}, expected READY"
        )
        assert time.monotonic() < deadline, f"harness still {status!r} after 480s, expected READY"
        time.sleep(2)
        status = _harness_status(control, harness_id)
    return harness["arn"]


_REFUSAL = ("runtimeClientError", "A toolUse content block is not permitted in the final message.")


def _sum_prompt(left: int, right: int) -> list:
    return [{"role": "user", "content": [{
        "text": f"What is {left} plus {right}? Answer with the integer only, without using tools.",
    }]}]


def _completed_reply(response) -> str:
    """The text of a stream that must end normally with end_turn; an error event fails it."""
    text, reasons = [], []
    try:
        for event in response["stream"]:
            if "contentBlockDelta" in event:
                text.append(event["contentBlockDelta"]["delta"].get("text", ""))
            if "messageStop" in event:
                reasons.append(event["messageStop"]["stopReason"])
    except ClientError as exc:
        raise AssertionError(f"the control stream ended with an error event: {exc.response['Error']!r}") from exc
    assert reasons and reasons[-1] == "end_turn", f"control stream stop reasons were {reasons!r}, expected end_turn"
    return "".join(text).replace(",", "")


def _stream_refusal(response):
    """``(events before the error, (code, message))`` of a stream that must end in an error event."""
    seen = []
    try:
        for event in response["stream"]:
            seen.append(next(iter(event)))
    except ClientError as exc:
        return seen, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    raise AssertionError(f"the stream completed without an error event; event kinds were {seen!r}")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A final message holding a toolUse block is refused inside the InvokeHarness stream with a
    runtimeClientError before any message starts, so a caller cannot dispatch a tool directly,
    while the same session keeps answering a normal turn before and after the refusal.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    harness_arn = _ready_harness(ctx, control, _execution_role(ctx, iam))
    seed = hashlib.sha256(ctx.unique_name("operands").encode()).digest()
    session_id = (ctx.unique_name("sim2real-session-").replace("_", "-") + "0" * 40)[:64]

    def invoke(messages):
        return data.invoke_harness(harnessArn=harness_arn, runtimeSessionId=session_id, messages=messages)

    first = (1000 + seed[0] * 31 + seed[1], 1000 + seed[2] * 29 + seed[3])
    reply = _completed_reply(invoke(_sum_prompt(*first)))
    assert str(sum(first)) in reply, f"control turn does not contain the sum {sum(first)}: {reply[-300:]!r}"

    tool_use_id = "sim2real" + seed.hex()[:16]
    seen, refusal = _stream_refusal(invoke([{
        "role": "assistant",
        "content": [{"toolUse": {"toolUseId": tool_use_id, "name": "shell", "input": {"command": "pwd"}}}],
    }]))
    assert refusal == _REFUSAL, f"a final toolUse message was refused with {refusal!r}, expected {_REFUSAL!r}"
    assert seen == [], f"the refused stream delivered {seen!r} before its error event, expected nothing"

    second = (1000 + seed[4] * 31 + seed[5], 1000 + seed[6] * 29 + seed[7])
    reply = _completed_reply(invoke(_sum_prompt(*second)))
    assert str(sum(second)) in reply, (
        f"the session did not answer a text turn after the refusal with the sum {sum(second)}: {reply[-300:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

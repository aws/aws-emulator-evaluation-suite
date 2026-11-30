"""invoke-harness-stream-frames-each-message-start-to-stop."""
from __future__ import annotations

import json
import random
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-harness-stream-frames-each-message-start-to-stop"
GROUP = "event-stream"
SERVICES = ["bedrock-agentcore"]

# A US cross-Region inference profile; the bare model id has no on-demand throughput here.
_PROFILE = "us.amazon.nova-micro-v1:0"
_CONTENT_EVENTS = ("contentBlockStart", "contentBlockDelta", "contentBlockStop")


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An InvokeHarness stream opens with an assistant messageStart; inside a message each content
    block opens with its contentBlockStart or first delta and gets one contentBlockStop before
    messageStop, and nothing follows a block's stop; the turn ends end_turn, then usage follows.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-get-started.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_arn = _agent_role(ctx, iam)
    harness_arn, harness_id = _make_harness(ctx, control, role_arn)
    _until_ready(control, harness_id)

    left, right = random.randint(11, 49), random.randint(11, 49)
    answer = str(left + right)
    question = f"What is {left} plus {right}? Answer with the number only."
    session = f"sim2real-{uuid.uuid4().hex}{uuid.uuid4().hex[:8]}"

    resp = data.invoke_harness(
        harnessArn=harness_arn,
        runtimeSessionId=session,
        messages=[{"role": "user", "content": [{"text": question}]}],
    )
    events = [(name, body) for event in resp["stream"] for name, body in event.items()]
    kinds = [name for name, _ in events]
    errors = [name for name in kinds if name.endswith("Exception") or name == "runtimeClientError"]
    assert not errors, f"the stream carried error events {errors!r}; sequence {kinds!r}"

    assert kinds and kinds[0] == "messageStart", f"the stream did not open with messageStart: {kinds!r}"
    starts = [body for name, body in events if name == "messageStart"]
    roles = {body.get("role") for body in starts}
    assert roles <= {"assistant", "user"} and events[0][1].get("role") == "assistant", (
        f"messageStart roles were {sorted(map(str, roles))!r}; the first was {events[0][1]!r}"
    )

    in_message = False
    open_blocks: set[int] = set()
    closed_blocks: set[int] = set()
    stopped_total = 0
    text = []
    for position, (name, body) in enumerate(events):
        if name == "messageStart":
            assert not in_message, f"messageStart at {position} inside an open message: {kinds!r}"
            in_message, open_blocks, closed_blocks = True, set(), set()
        elif name == "messageStop":
            assert in_message, f"messageStop at {position} with no open message: {kinds!r}"
            assert not open_blocks, (
                f"messageStop at {position} left blocks {sorted(open_blocks)!r} open: {kinds!r}"
            )
            in_message = False
        elif name in _CONTENT_EVENTS:
            assert in_message, f"{name} at {position} outside any message: {kinds!r}"
            index = body["contentBlockIndex"]
            assert index not in closed_blocks, (
                f"{name} at {position} names block {index} after its contentBlockStop: {kinds!r}"
            )
            if name == "contentBlockStart":
                # A start, when sent, comes before anything else in its block.
                assert index not in open_blocks, (
                    f"contentBlockStart at {position} for block {index}, already open: {kinds!r}"
                )
                open_blocks.add(index)
            elif name == "contentBlockDelta":
                open_blocks.add(index)
                if body["delta"].get("text"):
                    text.append(body["delta"]["text"])
            else:
                assert index in open_blocks, (
                    f"contentBlockStop at {position} for block {index}, never opened: {kinds!r}"
                )
                open_blocks.discard(index)
                closed_blocks.add(index)
                stopped_total += 1
    assert not in_message, f"the stream ended inside an open message: {kinds!r}"
    assert stopped_total > 0, f"no content block was opened and stopped: {kinds!r}"

    stops = [body["stopReason"] for name, body in events if name == "messageStop"]
    assert stops and stops[-1] == "end_turn", f"the last messageStop reasons were {stops!r}"
    last_stop = len(kinds) - 1 - kinds[::-1].index("messageStop")
    metadata = [body for name, body in events[last_stop:] if name == "metadata"]
    assert len(metadata) == 1, f"expected one metadata event after the last messageStop: {kinds!r}"
    usage = metadata[0]["usage"]
    assert usage["inputTokens"] > 0 and usage["outputTokens"] > 0, f"usage was {usage!r}"
    assert usage["totalTokens"] >= usage["inputTokens"] + usage["outputTokens"], (
        f"totalTokens is below inputTokens + outputTokens: {usage!r}"
    )

    reply = "".join(text).replace(",", "")
    assert re.search(rf"(?<!\d){answer}(?!\d)", reply), (
        f"the streamed text {reply!r} does not hold the sum {answer!r} as a whole number"
    )


def _swallow(fn, *gone):
    """Run one teardown call; only the codes that mean the target is already gone are ignored."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_it


def _agent_role(ctx, iam):
    name = ctx.unique_name("sim2real-harness-exec-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # The harness calls the model and reads and writes the memory it provisions for itself.
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream",
                                       "bedrock:Converse", "bedrock:ConverseStream",
                                       "bedrock:GetInferenceProfile"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "bedrock-agentcore:*", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="harness-run", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_swallow(lambda: iam.delete_role_policy(RoleName=name, PolicyName="harness-run"),
                            "NoSuchEntity"))
    return role["Role"]["Arn"]


def _make_harness(ctx, control, role_arn):
    name = ctx.unique_name("sim2realstream").replace("-", "_")[:40]
    created = None
    # A role made moments ago may not be assumable yet; CreateHarness says so with these codes.
    for attempt in range(8):
        try:
            created = control.create_harness(
                harnessName=name, executionRoleArn=role_arn,
                model={"bedrockModelConfig": {"modelId": _PROFILE}},
                tags={"sim2real": CHECK},
            )["harness"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    harness_id = created["harnessId"]
    ctx.on_cleanup(lambda hid=harness_id: _remove_harness(control, hid))
    return created["arn"], harness_id


def _remove_harness(control, harness_id):
    """Delete once the harness is out of a transitional status, then wait until it is gone."""
    deadline = time.monotonic() + 600
    asked = False
    delay = 1.0
    while True:
        try:
            status = control.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status in ("READY", "CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED"):
            control.delete_harness(harnessId=harness_id, deleteManagedMemory=True)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still present after 600 s, status {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _until_ready(control, harness_id):
    deadline = time.monotonic() + 300
    status = None
    delay = 1.0
    while time.monotonic() < deadline:
        status = control.get_harness(harnessId=harness_id)["harness"]["status"]
        if status == "READY":
            return
        if status.endswith("_FAILED"):
            raise AssertionError(f"the harness reached {status!r}")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError(f"the harness was not READY within 300 s; last status {status!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

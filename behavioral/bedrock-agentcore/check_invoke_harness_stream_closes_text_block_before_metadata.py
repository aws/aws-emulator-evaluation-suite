"""invoke-harness-stream-closes-text-block-before-metadata."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-harness-stream-closes-text-block-before-metadata"
GROUP = "event-stream"
SERVICES = ["bedrock-agentcore"]

# A cross-Region inference profile: the bare model id has no on-demand throughput in this Region.
_MODEL_ID = "us.amazon.nova-micro-v1:0"
_BUSY = ("CREATING", "UPDATING", "DELETING")


def _execution_role(ctx, iam) -> str:
    """A role the harness assumes, allowed to call the model and write its runtime logs."""
    name = ctx.unique_name("sim2real-hstream-")[:64]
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
    name = ctx.unique_name("sim2realhstream").replace("-", "_")[:40]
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


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeHarness streams each content block's text deltas under one index, closes that index with
    one contentBlockStop before messageStop, and ends with a metadata event whose token counts add up.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    harness_arn = _ready_harness(ctx, control, _execution_role(ctx, iam))

    seed = hashlib.sha256(ctx.unique_name("operands").encode()).digest()
    left, right = 1000 + seed[0] * 31 + seed[1], 1000 + seed[2] * 29 + seed[3]
    answer = str(left + right)
    session_id = ctx.unique_name("sim2real-session-").replace("_", "-")
    session_id = (session_id + "0" * 40)[:64]

    response = data.invoke_harness(
        harnessArn=harness_arn,
        runtimeSessionId=session_id,
        messages=[{"role": "user", "content": [{
            "text": f"What is {left} plus {right}? Answer with the integer only, without using tools.",
        }]}],
    )
    events = [(next(iter(event)), event[next(iter(event))]) for event in response["stream"]]
    kinds = [kind for kind, _ in events]

    assert kinds and kinds[0] == "messageStart", f"stream opened with {kinds[:3]!r}, expected messageStart"
    assert events[0][1].get("role") == "assistant", f"messageStart role was {events[0][1]!r}, expected assistant"

    delta_positions: dict[int, list[int]] = {}
    text_by_index: dict[int, str] = {}
    for pos, (kind, body) in enumerate(events):
        if kind == "contentBlockDelta":
            index = body["contentBlockIndex"]
            delta_positions.setdefault(index, []).append(pos)
            text_by_index[index] = text_by_index.get(index, "") + body["delta"].get("text", "")
    assert delta_positions, f"no contentBlockDelta event arrived; event kinds were {sorted(set(kinds))!r}"

    stops = [(pos, body["contentBlockIndex"]) for pos, (kind, body) in enumerate(events) if kind == "contentBlockStop"]
    starts = {body["contentBlockIndex"] for kind, body in events if kind == "contentBlockStart"}
    stop_indices = [index for _, index in stops]
    assert sorted(stop_indices) == sorted(set(delta_positions) | starts), (
        f"contentBlockStop indices {stop_indices!r} do not close each opened block exactly once; "
        f"blocks with deltas {sorted(delta_positions)!r}, blocks started {sorted(starts)!r}"
    )
    for stop_pos, index in stops:
        late = [p for p in delta_positions.get(index, []) if p > stop_pos]
        assert not late, f"block {index} got {len(late)} delta(s) after its contentBlockStop at event {stop_pos}"

    message_stops = [pos for pos, kind in enumerate(kinds) if kind == "messageStop"]
    assert message_stops, f"no messageStop event arrived; event kinds were {sorted(set(kinds))!r}"
    assert max(pos for pos, _ in stops) < message_stops[-1], (
        f"a contentBlockStop arrived after the final messageStop (stops at {[p for p, _ in stops]!r}, "
        f"final messageStop at {message_stops[-1]})"
    )
    final_reason = events[message_stops[-1]][1]["stopReason"]
    assert final_reason == "end_turn", f"final messageStop stopReason was {final_reason!r}, expected end_turn"

    assert kinds[-1] == "metadata", f"stream ended with {kinds[-1]!r}, expected the metadata event last"
    usage = events[-1][1]["usage"]
    assert usage["inputTokens"] > 0 and usage["outputTokens"] > 0, f"metadata usage counted no tokens: {usage!r}"
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
        f"metadata totalTokens {usage['totalTokens']} != inputTokens {usage['inputTokens']} "
        f"+ outputTokens {usage['outputTokens']}"
    )
    latency = events[-1][1]["metrics"]["latencyMs"]
    assert latency >= 0, f"metadata latencyMs was {latency!r}, expected a non-negative count"

    reply = "".join(text_by_index[i] for i in sorted(text_by_index)).replace(",", "")
    assert answer in reply, f"the streamed text deltas do not contain the sum {answer}: {reply[-300:]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""harness-inline-tool-call-streams-content-block-start."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-inline-tool-call-streams-content-block-start"
GROUP = "harness-tools"
SERVICES = ["bedrock-agentcore"]

# A cross-Region inference profile of a model with tool use, served on demand.
_PROFILE = "us.amazon.nova-micro-v1:0"
_FOUNDATION = "amazon.nova-micro-v1:0"
_TOOL_NAME = "parcel_weight"
_ATTEMPTS = 3
_TOOL_USE_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
# Delta kinds whose block has no contentBlockStart member: their first delta opens the block.
_STARTLESS = {"text", "reasoningContent"}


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


def _reap_log_groups(logs, prefix: str, *, reads: int = 10, interval_s: float = 6.0,
                     budget_s: float = 300.0) -> None:
    """Delete every log group under ``prefix`` until ``reads`` consecutive reads find none."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        names = [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]]
        if names:
            absent = 0
            for name in names:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _role(ctx, iam) -> str:
    """The harness's execution role: the one model, the AgentCore data plane and its runtime logs."""
    name = ctx.unique_name("sim2real-hns-tool")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    inline = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
         "Resource": [f"arn:aws:bedrock:{ctx.region}:{ctx.account}:inference-profile/{_PROFILE}",
                      f"arn:aws:bedrock:*::foundation-model/{_FOUNDATION}"]},
        {"Effect": "Allow", "Action": "bedrock-agentcore:*",
         "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="harness-run", PolicyDocument=json.dumps(inline))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="harness-run"),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no condition saying a new role is assumable; the create also retries.
    time.sleep(10)
    return arn


def _harness(ctx, control, logs, role_arn: str) -> dict:
    """A READY harness with no tools of its own; at cleanup it and its runtime are gone before its logs are reaped."""
    name = "sim2realhnstool" + uuid.uuid4().hex[:12]
    ctx.on_cleanup(lambda: _reap_log_groups(logs, f"/aws/bedrock-agentcore/runtimes/harness_{name}-"))
    made = None
    for attempt in range(8):
        try:
            made = control.create_harness(harnessName=name, executionRoleArn=role_arn,
                                          model={"bedrockModelConfig": {"modelId": _PROFILE}},
                                          tags={"sim2real": CHECK})["harness"]
            break
        except ClientError as exc:
            # A just-created role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    harness_id = made["harnessId"]
    held: dict = {}

    def _gone(read, what: str) -> None:
        deadline, delay = time.monotonic() + 600, 1.0
        while True:
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"{what} still present 600s after the harness delete")
            time.sleep(delay)
            delay = min(delay * 2, 10.0)

    def _delete_and_wait() -> None:
        deadline, delay = time.monotonic() + 300, 1.0
        while control.get_harness(harnessId=harness_id)["harness"]["status"] in ("CREATING", "UPDATING"):
            if time.monotonic() > deadline:
                raise AssertionError(f"harness {harness_id} never settled before its delete")
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
        control.delete_harness(harnessId=harness_id)
        _gone(lambda: control.get_harness(harnessId=harness_id), f"harness {harness_id}")
        if "runtime_id" in held:
            _gone(lambda: control.get_agent_runtime(agentRuntimeId=held["runtime_id"]),
                  "the harness's runtime")

    ctx.on_cleanup(_teardown(_delete_and_wait, "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", harness_id), (
        f"harnessId has {len(harness_id)} characters and is not the harness name, '-' and ten alphanumerics")
    assert made["arn"] == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:harness/{harness_id}", (
        "the harness arn is not this account's harness ARN in this Region ending in harnessId")
    deadline, delay = time.monotonic() + 400, 1.0
    got = control.get_harness(harnessId=harness_id)["harness"]
    while got["status"] == "CREATING" and time.monotonic() < deadline:
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
        got = control.get_harness(harnessId=harness_id)["harness"]
    assert got["status"] == "READY", f"the harness settled in {got['status']!r}, expected 'READY'"
    env = got["environment"]["agentCoreRuntimeEnvironment"]
    held["runtime_id"] = env["agentRuntimeId"]
    return {"arn": made["arn"]}


def _session(ctx, data, harness_arn: str) -> str:
    """A fresh harness session id, stopped at cleanup so the session's microVM ends first."""
    session = "sim2real-hns-" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    ctx.on_cleanup(_teardown(lambda: data.stop_runtime_session(agentRuntimeArn=harness_arn,
                                                               runtimeSessionId=session),
                             "ResourceNotFoundException"))
    return session


def _events(resp) -> list:
    """Every event of one harness invocation; an error event fails the check, quoted."""
    events = list(resp["stream"])
    for event in events:
        for key in ("internalServerException", "validationException", "runtimeClientError"):
            assert key not in event, f"the stream carried an error event {event!r}"
    return events


def _blocks(events: list) -> list:
    """(index, start payload, deltas) of every block, in stream order; each must stop, a stop names an
    open block, and a delta names an open block unless it is a text or reasoning delta opening its own."""
    blocks, open_ = [], {}
    for event in events:
        if "contentBlockStart" in event:
            index = event["contentBlockStart"]["contentBlockIndex"]
            assert index not in open_, f"content block {index} started again before it stopped"
            open_[index] = (event["contentBlockStart"]["start"], [])
        elif "contentBlockDelta" in event:
            index = event["contentBlockDelta"]["contentBlockIndex"]
            delta = event["contentBlockDelta"]["delta"]
            if index not in open_:
                assert set(delta) <= _STARTLESS, (
                    f"a {sorted(delta)!r} contentBlockDelta named block {index}, which is not open")
                open_[index] = ({}, [])
            open_[index][1].append(delta)
        elif "contentBlockStop" in event:
            index = event["contentBlockStop"]["contentBlockIndex"]
            assert index in open_, f"a contentBlockStop named block {index}, which is not open"
            blocks.append((index, *open_.pop(index)))
    assert not open_, f"content blocks {sorted(open_)!r} started but never stopped"
    return blocks


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A turn in which the model calls an inline tool streams, per tool block, a contentBlockStart naming
    it, input deltas on that index forming a JSON object, a stop, and stopReason tool_use; the next
    turn's stream opens a toolResult block echoing each issued toolUseId and ends with a messageStop.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_InvokeHarness.html
    """
    iam, logs = ctx.client("iam"), ctx.client("logs")
    control, data = ctx.client("bedrock-agentcore-control"), ctx.client("bedrock-agentcore")
    harness = _harness(ctx, control, logs, _role(ctx, iam))
    tool = {"type": "inline_function", "name": _TOOL_NAME, "config": {"inlineFunction": {
        "description": "Returns the weight in grams of the parcel with the given tracking code.",
        "inputSchema": {"type": "object", "properties": {"tracking_code": {"type": "string"}},
                        "required": ["tracking_code"]}}}}
    code = "TRK" + uuid.uuid4().hex[:8].upper()
    ask = [{"role": "user", "content": [{"text": f"Use the {_TOOL_NAME} tool to look up parcel {code}."}]}]

    # The model chooses whether to call the tool; a turn answered in text is retried in a fresh session.
    for _ in range(_ATTEMPTS):
        session = _session(ctx, data, harness["arn"])
        first = _events(data.invoke_harness(harnessArn=harness["arn"], runtimeSessionId=session,
                                            tools=[tool], messages=ask))
        started = _blocks(first)
        if any("toolUse" in start for _, start, _ in started):
            break
    else:
        raise AssertionError(f"the model answered without calling {_TOOL_NAME} in {_ATTEMPTS} turns")

    issued = []
    for index, start, deltas in (block for block in started if "toolUse" in block[1]):
        use = start["toolUse"]
        assert use["name"] == _TOOL_NAME, f"tool block {index} named {use['name']!r}, expected {_TOOL_NAME!r}"
        assert deltas and all(set(d) == {"toolUse"} for d in deltas), (
            f"tool block {index} carried deltas {deltas!r}, expected toolUse input deltas only")
        tool_input = "".join(d["toolUse"]["input"] for d in deltas)
        parsed = json.loads(tool_input)
        assert isinstance(parsed, dict), f"tool block {index} input {tool_input!r} is not a JSON object"
        use_id = use["toolUseId"]
        assert isinstance(use_id, str) and _TOOL_USE_ID.fullmatch(use_id), (
            f"tool block {index} carried a toolUseId of {len(str(use_id))} characters, expected 1 to 64 "
            f"letters, digits, '_' or '-'")
        issued.append(use_id)
    reasons = [e["messageStop"]["stopReason"] for e in first if "messageStop" in e]
    assert reasons[-1:] == ["tool_use"], f"a turn with tool blocks stopped with {reasons!r}, expected tool_use"

    grams = 10_000 + int(uuid.uuid4().hex[:4], 16)
    results = [{"toolResult": {"toolUseId": use_id, "status": "success",
                               "content": [{"text": f"{grams} grams"}]}} for use_id in issued]
    second = _events(data.invoke_harness(harnessArn=harness["arn"], runtimeSessionId=session,
                                         tools=[tool], messages=[{"role": "user", "content": results}]))
    echoed = [(start["toolResult"]["toolUseId"], start["toolResult"]["status"])
              for _, start, _ in _blocks(second) if "toolResult" in start]
    assert sorted(echoed) == sorted((use_id, "success") for use_id in issued), (
        f"the next turn streamed toolResult blocks {echoed!r}, expected one per issued toolUseId, "
        f"each with status success")
    stops = [pos for pos, e in enumerate(second) if "messageStop" in e]
    assert stops, f"the turn answering the tool result carried no messageStop: {second!r}"
    late = [e for e in second[stops[-1] + 1:] if any(k.startswith("contentBlock") for k in e)]
    assert not late, f"content events followed the final messageStop: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

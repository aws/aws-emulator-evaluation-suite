"""create-harness-configuration-reads-back-through-get-harness."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-harness-configuration-reads-back-through-get-harness"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_MODEL = "global.amazon.nova-2-lite-v1:0"
_PROMPT = "Answer questions about the warehouse inventory in one short sentence."
_TOOL_DESCRIPTION = "Return the units on hand for one SKU."
_TOOL_SCHEMA = {
    "type": "object",
    "properties": {"sku": {"type": "string"}},
    "required": ["sku"],
}


def _make_role(ctx) -> str:
    """An execution role the harness assumes, allowed only to invoke Bedrock models."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-hcfg-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    invoke = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
            "Resource": [
                "arn:aws:bedrock:*::foundation-model/*",
                f"arn:aws:bedrock:*:{ctx.account}:inference-profile/*",
            ],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-models", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-models"))
    return arn


def _create_once_role_assumable(bac, kwargs: dict) -> dict:
    """CreateHarness, retried a bounded number of times while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return bac.create_harness(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower():
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _remove_harness(bac, harness_id: str) -> None:
    """Delete the harness once it is out of a transition and wait until GetHarness says not found."""
    deadline = time.monotonic() + 600.0
    asked = False
    pause = 2.0
    while True:
        try:
            status = bac.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "UPDATING", "DELETING"):
            bac.delete_harness(harnessId=harness_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still present in status {status!r} after 600 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _settle(bac, harness_id: str) -> dict:
    """Read the harness until it leaves CREATING, within 600 s; returns the last read."""
    deadline = time.monotonic() + 600.0
    pause = 2.0
    while True:
        got = bac.get_harness(harnessId=harness_id)["harness"]
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"harness never left {got['status']!r} within 600 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _provision(ctx, bac, request: dict) -> tuple[dict, dict]:
    """Create the harness and read it settled; a CREATE_FAILED that names the role, which a role
    not yet assumable after IAM propagation produces, deletes it and creates again (bounded)."""
    for attempt in range(3):
        created = _create_once_role_assumable(bac, request)["harness"]
        harness_id = created["harnessId"]
        ctx.on_cleanup(lambda hid=harness_id: _remove_harness(bac, hid))
        got = _settle(bac, harness_id)
        reason = str(got.get("failureReason") or "").lower()
        if got["status"] != "CREATE_FAILED" or "role" not in reason or attempt == 2:
            return created, got
        _remove_harness(bac, harness_id)
        time.sleep(10.0 * (attempt + 1))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The model, system prompt, inline tool, allowed tools, runtime environment, environment
    variables, memory, truncation and limits CreateHarness sets read back unchanged from GetHarness
    once the harness is READY."""
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _make_role(ctx)
    name = ctx.unique_name("sim2real_hcfg_").replace("-", "_")[:40]
    request = {
        "harnessName": name,
        "executionRoleArn": role_arn,
        "model": {"bedrockModelConfig": {"modelId": _MODEL, "maxTokens": 512, "temperature": 0.25}},
        "systemPrompt": [{"text": _PROMPT}],
        "tools": [{
            "type": "inline_function",
            "name": "lookup_stock",
            "config": {"inlineFunction": {
                "description": _TOOL_DESCRIPTION,
                "inputSchema": _TOOL_SCHEMA,
            }},
        }],
        "allowedTools": ["lookup_stock"],
        "environment": {"agentCoreRuntimeEnvironment": {
            "lifecycleConfiguration": {"idleRuntimeSessionTimeout": 600, "maxLifetime": 3600},
            "networkConfiguration": {"networkMode": "PUBLIC"},
        }},
        "environmentVariables": {"INVENTORY_REGION": "north", "REPLY_STYLE": "terse"},
        "memory": {"disabled": {}},
        "truncation": {"strategy": "sliding_window", "config": {"slidingWindow": {"messagesCount": 12}}},
        "maxIterations": 7,
        "maxTokens": 2048,
        "timeoutSeconds": 300,
        "tags": {"sim2real": CHECK},
    }
    created, got = _provision(ctx, bac, request)
    harness_id = created["harnessId"]
    assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,39}-[a-zA-Z0-9]{10}", harness_id), (
        f"harnessId has an unexpected shape ({len(harness_id)} characters)"
    )
    expected_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:harness/{harness_id}"
    assert created["arn"] == expected_arn, "the created harness ARN is not harness/<harnessId> in this account and Region"
    assert (got["harnessId"], got["arn"]) == (harness_id, expected_arn), "GetHarness names a different harness"
    assert got["status"] == "READY", f"harness ended {got['status']!r}: {got.get('failureReason')!r}"

    assert got["harnessName"] == name, f"harnessName read back {got['harnessName']!r}"
    assert got["executionRoleArn"] == role_arn, "executionRoleArn read back differs from the role created"
    model = got["model"]["bedrockModelConfig"]
    assert (model["modelId"], model["maxTokens"]) == (_MODEL, 512), f"model read back {model!r}"
    assert abs(model["temperature"] - 0.25) < 1e-6, f"temperature read back {model['temperature']!r}"
    assert got["systemPrompt"] == [{"text": _PROMPT}], f"systemPrompt read back {got['systemPrompt']!r}"
    tools = got["tools"]
    assert [(t["type"], t["name"]) for t in tools] == [("inline_function", "lookup_stock")], (
        f"tools read back {[(t.get('type'), t.get('name')) for t in tools]!r}"
    )
    inline = tools[0]["config"]["inlineFunction"]
    assert inline["description"] == _TOOL_DESCRIPTION, (
        f"tool description read back {inline['description']!r}"
    )
    assert inline["inputSchema"] == _TOOL_SCHEMA, f"tool inputSchema read back {inline['inputSchema']!r}"
    assert got["allowedTools"] == ["lookup_stock"], f"allowedTools read back {got['allowedTools']!r}"
    runtime_env = got["environment"]["agentCoreRuntimeEnvironment"]
    assert runtime_env["lifecycleConfiguration"] == {"idleRuntimeSessionTimeout": 600, "maxLifetime": 3600}, (
        f"lifecycleConfiguration read back {runtime_env['lifecycleConfiguration']!r}"
    )
    assert runtime_env["networkConfiguration"]["networkMode"] == "PUBLIC", (
        f"networkMode read back {runtime_env['networkConfiguration']!r}"
    )
    assert got["environmentVariables"] == {"INVENTORY_REGION": "north", "REPLY_STYLE": "terse"}, (
        f"environmentVariables read back with keys {sorted(got['environmentVariables'])!r}"
    )
    assert "disabled" in got["memory"], f"memory read back {got['memory']!r}, expected disabled"
    assert got["truncation"] == {"strategy": "sliding_window", "config": {"slidingWindow": {"messagesCount": 12}}}, (
        f"truncation read back {got['truncation']!r}"
    )
    limits = (got["maxIterations"], got["maxTokens"], got["timeoutSeconds"])
    assert limits == (7, 2048, 300), f"(maxIterations, maxTokens, timeoutSeconds) read back {limits!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

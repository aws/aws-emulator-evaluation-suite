"""create-memory-override-strategy-without-execution-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-memory-override-strategy-without-execution-role-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

# An in-Region foundation model; the memory only names it at create time.
_MODEL = "amazon.nova-lite-v1:0"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _gone_ok(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _strategies():
    """One built-in strategy overridden with its own extraction prompt and model."""
    return [{
        "customMemoryStrategy": {
            "name": "PreferenceOverride",
            "namespaceTemplates": ["/prefs/{actorId}/"],
            "configuration": {
                "userPreferenceOverride": {
                    "extraction": {
                        "appendToPrompt": "Record only the seat the user prefers on flights.",
                        "modelId": _MODEL,
                    }
                }
            },
        }
    }]


def _memory_role(ctx):
    """The execution role the service assumes to invoke the override's model."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mem-exec-")[:64]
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
    iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(
        _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity")
    )
    return arn


def _listed_names(ac):
    """Name of every memory ListMemories returns, read from GetMemory since summaries carry none."""
    names = []
    for page in ac.get_paginator("list_memories").paginate():
        for summary in page.get("memories", []):
            try:
                names.append(ac.get_memory(memoryId=summary["id"])["memory"]["name"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    return names


def _remove_memory(ac, memory_id):
    """Delete the memory once it leaves CREATING, then wait until it reads not-found."""
    deadline = time.monotonic() + 300
    sent = False
    while True:
        try:
            status = ac.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status != "CREATING":
            ac.delete_memory(memoryId=memory_id)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present ({status}) after teardown budget")
        time.sleep(2)


def _create_with_role(ac, name, role_arn):
    """CreateMemory with the role, retried while a just-created role is not yet usable (bounded)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ac.create_memory(
                name=name,
                eventExpiryDuration=7,
                memoryExecutionRoleArn=role_arn,
                memoryStrategies=_strategies(),
                tags={"sim2real": CHECK},
            )["memory"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A memory whose strategy overrides a built-in needs memoryExecutionRoleArn: without it
    CreateMemory is refused and no memory exists; the same request with the role is accepted.
    """
    ac = ctx.client("bedrock-agentcore-control")
    stem = "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name("sim2real_mem_"))[:40]
    bare_name = stem + "_a"

    code, message = _refusal(lambda: ac.create_memory(
        name=bare_name,
        eventExpiryDuration=7,
        memoryStrategies=_strategies(),
        tags={"sim2real": CHECK},
    ))
    assert (code, message) == (
        "ValidationException",
        "Validation failed during CreateMemory: Please provide memoryExecutionRoleArn as memory "
        "contains one or more Custom strategies",
    ), f"CreateMemory without a role answered {code!r} / {message!r}"

    role_arn = _memory_role(ctx)
    kept_name = stem + "_b"
    created = _create_with_role(ac, kept_name, role_arn)
    memory_id = created["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove_memory(ac, mid))

    deadline = time.monotonic() + 300
    while True:
        memory = ac.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert memory["status"] == "ACTIVE", f"memory with the role settled in {memory['status']!r}"
    assert memory["memoryExecutionRoleArn"] == role_arn, "the stored execution role is not the one passed"
    kinds = [s["type"] for s in memory["strategies"]]
    assert kinds == ["CUSTOM"], f"stored strategy types were {kinds!r}, expected one CUSTOM strategy"

    listed = _listed_names(ac)
    assert listed.count(kept_name) == 1, (
        f"ListMemories holds {listed.count(kept_name)} memories named as the accepted request, expected 1"
    )
    assert bare_name not in listed, (
        f"{listed.count(bare_name)} memory resource(s) exist under the refused request's name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

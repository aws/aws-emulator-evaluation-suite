"""create-memory-execution-role-trusting-other-service-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-memory-execution-role-trusting-other-service-rejected"
GROUP = "permission-chain"
SERVICES = ["bedrock-agentcore-control", "iam"]

_UNTRUSTED = "Validation failed during CreateMemory: Please provide a role with a valid trust policy"


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    })


def _refused(fn, on_accept):
    """(code, message) of the refusal ``fn`` raises; an acceptance is cleaned up and fails."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_accept(resp)
    raise AssertionError(f"CreateMemory was expected to be refused but returned {resp['memory'].get('status')!r}")


def _forget_memory(bac, memory_id):
    """Delete the memory and wait until it reads as not found, so its role outlives it."""
    deadline = time.monotonic() + 300
    deleted = False
    while True:
        try:
            status = bac.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status in ("ACTIVE", "FAILED"):
            try:
                bac.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still present in status {status!r} after 300 s")
        time.sleep(2)


def _memory_ids(bac):
    ids, token = [], None
    while True:
        page = bac.list_memories(**({"nextToken": token} if token else {}))
        ids.extend(m["id"] for m in page["memories"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMemory refuses an execution role whose trust policy does not admit AgentCore and
    creates nothing; once the role trusts bedrock-agentcore the identical request succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-configuring-custom-strategies.html
    """
    iam = ctx.client("iam")
    bac = ctx.client("bedrock-agentcore-control")

    role_name = ctx.unique_name("sim2real-xsvc-memrole-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    name = re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name("sim2real_xsvc_mem_"))[:48]

    def create():
        return bac.create_memory(
            name=name, eventExpiryDuration=7, memoryExecutionRoleArn=role_arn,
            tags={"sim2real": CHECK},
        )

    def adopt(resp):
        ctx.on_cleanup(lambda mid=resp["memory"]["id"]: _forget_memory(bac, mid))

    got = _refused(create, adopt)
    assert got == ("ValidationException", _UNTRUSTED), (
        f"CreateMemory with a role trusting only lambda returned {got!r}, "
        f"expected ('ValidationException', {_UNTRUSTED!r})"
    )
    leaked = [i for i in _memory_ids(bac) if i.startswith(f"{name}-")]
    assert leaked == [], f"{len(leaked)} memory resource(s) exist under the refused name"

    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_trust("bedrock-agentcore.amazonaws.com"))

    created = None
    delay = 1.0
    for attempt in range(10):
        try:
            created = create()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A trust policy update takes a moment to reach the service that assumes the role.
            if (err["Code"], err["Message"]) != ("ValidationException", _UNTRUSTED) or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    memory_id = created["memory"]["id"]
    ctx.on_cleanup(lambda: _forget_memory(bac, memory_id))
    assert memory_id.startswith(f"{name}-"), "the memory id does not begin with its name and a hyphen"
    assert memory_id in _memory_ids(bac), "ListMemories does not return the memory the identical request created"

    deadline = time.monotonic() + 300
    while True:
        memory = bac.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, (
            f"memory still {memory['status']!r} after 300 s: {memory.get('failureReason')!r}"
        )
        time.sleep(2)
    assert memory["memoryExecutionRoleArn"] == role_arn, "the memory does not carry the execution role it was given"
    assert memory["name"] == name, f"memory name read back as {memory['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

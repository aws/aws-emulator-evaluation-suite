"""code-interpreter-keeps-execution-role-through-ready."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-keeps-execution-role-through-ready"
GROUP = "code-interpreters"
SERVICES = ["bedrock-agentcore-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx, iam, name: str) -> str:
    """A role only the service may assume, for calls from this account; it carries no policy."""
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(ctx, control, name: str, **extra) -> str:
    """Create a sandboxed interpreter, retrying only while a new role is not yet usable."""
    for attempt in range(8):
        try:
            ci_id = control.create_code_interpreter(
                name=name, networkConfiguration={"networkMode": "SANDBOX"},
                tags={"sim2real": CHECK}, **extra,
            )["codeInterpreterId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda cid=ci_id: _delete(control, cid))
    return ci_id


def _delete(control, ci_id: str) -> None:
    """Delete the interpreter and wait until it is gone, so its role outlives it."""
    try:
        control.delete_code_interpreter(codeInterpreterId=ci_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            if control.get_code_interpreter(codeInterpreterId=ci_id)["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("a code interpreter was still present 120 s after its delete")


def _ready(control, ci_id: str) -> dict:
    deadline = time.monotonic() + 240
    while True:
        ci = control.get_code_interpreter(codeInterpreterId=ci_id)
        if ci["status"] != "CREATING":
            assert ci["status"] == "READY", f"an interpreter settled on {ci['status']!r}, not READY"
            return ci
        if time.monotonic() > deadline:
            raise AssertionError("a code interpreter was still CREATING after 240 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A code interpreter created with an execution role reaches READY still naming exactly that
    role, while its twin created without one reports no execution role; ListCodeInterpreters
    filtered to type CUSTOM includes both.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-s3-integration.html
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real_ci_").replace("-", "_")
    role_arn = _execution_role(ctx, iam, stem.replace("_", "-"))

    with_role = _create(ctx, control, f"{stem}_role", executionRoleArn=role_arn)
    without_role = _create(ctx, control, f"{stem}_bare")

    got = _ready(control, with_role)
    bare = _ready(control, without_role)

    assert got.get("executionRoleArn") == role_arn, (
        "the interpreter created with a role reports "
        f"{'a different role' if got.get('executionRoleArn') else 'no role'} once READY"
    )
    assert "executionRoleArn" not in bare, "the interpreter created without a role reports one"

    listed: set[str] = set()
    token = None
    for _ in range(50):
        kwargs = {"type": "CUSTOM", **({"nextToken": token} if token else {})}
        page = control.list_code_interpreters(**kwargs)
        listed.update(s["codeInterpreterId"] for s in page["codeInterpreterSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    assert {with_role, without_role} <= listed, (
        f"ListCodeInterpreters(type=CUSTOM) is missing {len({with_role, without_role} - listed)} "
        "of the two interpreters created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

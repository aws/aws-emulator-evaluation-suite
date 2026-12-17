"""create-harness-reused-client-token-with-changed-parameters-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-harness-reused-client-token-with-changed-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_HARNESS_DELETE_WAIT_S = 600.0
_HARNESS_READY_WAIT_S = 600.0


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(30.0, min(ceiling, left - 120.0))


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _execution_role(ctx) -> str:
    """A role the AgentCore service may assume, allowed only to invoke foundation models."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-hns-tok-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _gone_ok(lambda: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="invoke-models", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
            "Resource": "arn:aws:bedrock:*::foundation-model/*",
        }],
    }))
    ctx.on_cleanup(lambda r=role: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=r, PolicyName="invoke-models"), "NoSuchEntity"
    ))
    return arn


def _gone_ok(undo, *gone: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _create_once_role_is_usable(fn):
    """Call ``fn`` until the new role is assumable: at most 10 attempts, backing off."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _own_harnesses(bac, name: str) -> list:
    """Ids of every listed harness named ``name``, every page read."""
    ids = []
    kwargs: dict = {}
    while True:
        page = bac.list_harnesses(**kwargs)
        ids.extend(h["harnessId"] for h in page["harnesses"] if h["harnessName"] == name)
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _remove_harness(bac, harness_id: str) -> None:
    """Delete once the harness leaves a transitional status, then wait until a read reports it gone."""
    stop = time.monotonic() + _HARNESS_DELETE_WAIT_S
    sent = False
    pause = 2.0
    status = None
    while True:
        try:
            status = bac.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status in ("READY", "CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED"):
            try:
                bac.delete_harness(harnessId=harness_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > stop:
            raise AssertionError(f"harness still {status!r} after the delete wait")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateHarness replayed with the same client token and identical parameters returns the first harness;
    the same token with a changed parameter is refused and creates nothing, and the identical replay still works.
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _execution_role(ctx)
    name = ("h" + "".join(c for c in ctx.unique_name("tok") if c.isalnum()))[:40]
    token = f"hns{uuid.uuid4().hex}{uuid.uuid4().hex}"
    request = {"harnessName": name, "executionRoleArn": role_arn, "clientToken": token, "tags": {"sim2real": CHECK}}

    first = _create_once_role_is_usable(lambda: bac.create_harness(**request))["harness"]
    harness_id = first["harnessId"]
    ctx.on_cleanup(lambda hid=harness_id: _remove_harness(bac, hid))
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", harness_id), (
        f"CreateHarness returned id {harness_id!r}, expected the harness name, a hyphen and 10 characters"
    )

    replay = bac.create_harness(**request)["harness"]
    assert (replay["harnessId"], replay["harnessName"]) == (harness_id, name), (
        f"an identical replay answered harness {replay['harnessName']!r}, not the one the first call made"
    )

    changed = dict(request, maxIterations=7)
    code, message = _refusal(lambda: bac.create_harness(**changed))
    assert code == "ConflictException", f"the token reused with a changed parameter gave {code!r}: {message!r}"
    # The message names the harness the token already made; that id is matched to the first answer.
    assert message.replace(harness_id, "<harnessId>") == (
        "Same client token used with different request parameters for resource id: <harnessId>"
    ), f"the token reused with a changed parameter gave message {message!r}"

    stop = time.monotonic() + _budget(ctx, _HARNESS_READY_WAIT_S)
    while True:
        current = bac.get_harness(harnessId=harness_id)["harness"]
        if current["status"] not in ("CREATING", "UPDATING"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"harness still {current['status']!r} when the wait ran out")
        time.sleep(2)
    assert current["status"] == "READY", f"harness settled in {current['status']!r}, expected 'READY'"
    assert current.get("maxIterations") != 7, "the refused request's maxIterations reached the harness"
    named = _own_harnesses(bac, name)
    assert named == [harness_id], f"ListHarnesses shows {len(named)} harnesses under this name, expected one"

    again = bac.create_harness(**request)["harness"]
    assert again["harnessId"] == harness_id, "an identical replay after the refusal answered another harness"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

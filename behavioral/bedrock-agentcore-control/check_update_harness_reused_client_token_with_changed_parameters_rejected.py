"""update-harness-reused-client-token-with-changed-parameters-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-harness-reused-client-token-with-changed-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_PROMPT_A = [{"text": "Answer in one short sentence."}]
_PROMPT_B = [{"text": "Answer with a numbered list."}]
_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,39}-[a-zA-Z0-9]{10}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token() -> str:
    """A fresh client token inside the 33-256 character alphanumeric grammar."""
    return f"sim2real{uuid.uuid4().hex}"


def _run_policy(ctx, name: str) -> dict:
    """The permissions a public-network harness named ``name`` runs with."""
    here = f"{ctx.region}:{ctx.account}"
    runtime_logs = f"arn:aws:logs:{here}:log-group:/aws/bedrock-agentcore/runtimes/*"
    directory = f"arn:aws:bedrock-agentcore:{here}:workload-identity-directory/default"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
         "Resource": ["arn:aws:bedrock:*::foundation-model/*", f"arn:aws:bedrock:{here}:*"]},
        {"Effect": "Allow", "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"],
         "Resource": "*"},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules",
            "xray:GetSamplingTargets"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
         "Resource": runtime_logs},
        {"Effect": "Allow", "Action": "logs:DescribeLogGroups",
         "Resource": f"arn:aws:logs:{here}:log-group:*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{runtime_logs}:log-stream:*"},
        {"Effect": "Allow", "Action": "logs:PutResourcePolicy", "Resource": "*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}}},
        {"Effect": "Allow",
         "Action": ["bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
         "Resource": [directory, f"{directory}/workload-identity/harness_{name}-*"]},
        {"Effect": "Allow", "Resource": f"arn:aws:bedrock-agentcore:{here}:memory/{name}-*", "Action": [
            "bedrock-agentcore:CreateEvent", "bedrock-agentcore:DeleteEvent", "bedrock-agentcore:GetEvent",
            "bedrock-agentcore:ListEvents", "bedrock-agentcore:RetrieveMemoryRecords"]},
    ]}


def _execution_role(ctx, name: str) -> str:
    """The role a harness assumes, trusting AgentCore and carrying its run policy inline."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-hns-exec-")[:64]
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
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = _run_policy(ctx, name)
    iam.put_role_policy(RoleName=role, PolicyName="harness-run", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="harness-run"), "NoSuchEntity")
    )
    return arn


def _create(bac, name, role_arn):
    """CreateHarness, retried while a just-created role is not yet assumable."""
    for attempt in range(8):
        try:
            return bac.create_harness(
                harnessName=name, executionRoleArn=role_arn, tags={"sim2real": CHECK}
            )["harness"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _settled(bac, harness_id, *, budget_s: float = 600.0) -> dict:
    """GetHarness until it leaves CREATING and UPDATING, backing off from 2 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        h = bac.get_harness(harnessId=harness_id)["harness"]
        if h["status"] not in ("CREATING", "UPDATING"):
            return h
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still {h['status']!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _versions(bac, harness_id) -> list:
    """Every harnessVersion ListHarnessVersions reports, sorted numerically."""
    found, token = [], None
    for _ in range(10):
        kwargs = {"harnessId": harness_id, **({"nextToken": token} if token else {})}
        page = bac.list_harness_versions(**kwargs)
        found.extend(int(v["harnessVersion"]) for v in page["harnessVersions"])
        token = page.get("nextToken")
        if not token:
            return sorted(found)
    raise AssertionError("ListHarnessVersions did not end after 10 pages")


def _rejection(fn):
    """(code, message) of the ClientError ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {out!r}")


def _delete_harness(bac, harness_id):
    """DeleteHarness unless GetHarness already finds none, then wait until it finds none."""
    try:
        bac.get_harness(harnessId=harness_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    bac.delete_harness(harnessId=harness_id)
    deadline = time.monotonic() + 420
    pause = 2.0
    while True:
        try:
            bac.get_harness(harnessId=harness_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("harness still readable 420s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateHarness repeated with its client token and identical parameters succeeds with no new
    version, while the same token with a different systemPrompt is refused and changes nothing.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_hns_"))[:40]
    role_arn = _execution_role(ctx, name)
    # fixed-wait: a new role is assumable by the service only after IAM propagates it, and a
    # harness accepted before that fails in the background rather than at the create call.
    time.sleep(15)
    harness_id = _create(bac, name, role_arn)["harnessId"]
    ctx.on_cleanup(_teardown(lambda: _delete_harness(bac, harness_id), "ResourceNotFoundException"))
    assert _ID.fullmatch(harness_id), f"harnessId of {len(harness_id)} chars is not a harness id"

    base = _settled(bac, harness_id)
    assert base["status"] == "READY", (
        f"harness settled in {base['status']!r}, not READY: {base.get('failureReason')!r}"
    )
    v1 = int(base["harnessVersion"])

    token = _token()
    first = bac.update_harness(harnessId=harness_id, clientToken=token, systemPrompt=_PROMPT_A)["harness"]
    after_first = _settled(bac, harness_id)
    assert after_first["status"] == "READY", f"harness settled in {after_first['status']!r} after update"
    v2 = int(after_first["harnessVersion"])
    assert v2 == v1 + 1, f"the first update moved harnessVersion {v1} -> {v2}, expected {v1 + 1}"
    history = _versions(bac, harness_id)

    replay = bac.update_harness(harnessId=harness_id, clientToken=token, systemPrompt=_PROMPT_A)["harness"]
    answered = (first.get("harnessVersion"), replay.get("harnessVersion"))
    assert answered == (str(v2), str(v2)), (
        f"the first update and its replay answered versions {answered!r}, expected both {str(v2)!r}"
    )
    after_replay = _settled(bac, harness_id)
    assert int(after_replay["harnessVersion"]) == v2, (
        f"the replay moved harnessVersion {v2} -> {after_replay['harnessVersion']!r}"
    )
    assert _versions(bac, harness_id) == history, (
        f"the replay changed the version history {history!r} -> {_versions(bac, harness_id)!r}"
    )

    code, message = _rejection(
        lambda: bac.update_harness(harnessId=harness_id, clientToken=token, systemPrompt=_PROMPT_B)
    )
    assert code == "ConflictException", f"reusing the token with another systemPrompt answered {code!r}"
    conflict = "Same client token used with different request parameters for resource id: <id>"
    assert message.replace(harness_id, "<id>") == conflict, (
        f"the token conflict message, its id elided, is {message.replace(harness_id, '<id>')!r}"
    )
    held = _settled(bac, harness_id)
    assert (int(held["harnessVersion"]), held.get("systemPrompt")) == (v2, _PROMPT_A), (
        f"the refused update left version {held['harnessVersion']!r} and prompt {held.get('systemPrompt')!r}"
    )

    bac.update_harness(harnessId=harness_id, clientToken=_token(), systemPrompt=_PROMPT_B)
    moved = _settled(bac, harness_id)
    assert moved["status"] == "READY", f"harness settled in {moved['status']!r} after the fresh-token update"
    assert (int(moved["harnessVersion"]), moved.get("systemPrompt")) == (v2 + 1, _PROMPT_B), (
        f"a fresh token gave version {moved['harnessVersion']!r} and prompt {moved.get('systemPrompt')!r}"
    )

    _delete_harness(bac, harness_id)
    code, message = _rejection(lambda: bac.get_harness(harnessId=harness_id))
    assert code == "ResourceNotFoundException", f"a deleted harness read back as {code!r}"
    assert message.replace(harness_id, "<id>") == "Agent with name <id> not found.", (
        f"the not-found message for the deleted harness, its id elided, is {message.replace(harness_id, '<id>')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

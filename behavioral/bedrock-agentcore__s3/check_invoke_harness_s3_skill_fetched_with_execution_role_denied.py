"""invoke-harness-s3-skill-fetched-with-execution-role-denied."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-harness-s3-skill-fetched-with-execution-role-denied"
GROUP = "skills"
SERVICES = ["bedrock-agentcore", "s3"]

# A cross-Region inference profile: the bare model id has no on-demand throughput here.
_MODEL_ID = "us.amazon.nova-micro-v1:0"
_SKILL_NAME = "harbor-lookout"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_DENIED_RE = re.compile(
    r"^An error occurred \(AccessDenied\) when calling the ListObjectsV2 operation: User: "
    r"arn:aws:sts::(?P<account>\d{12}):assumed-role/(?P<role>[^/]+)/(?P<session>[^ ]+) "
)
_PROPAGATING_RE = re.compile(
    r"^An error occurred \(AccessDenied\) when calling the (ListObjectsV2|GetObject) operation: "
)


def _skill_body(token: str) -> str:
    return (
        f"---\nname: {_SKILL_NAME}\ndescription: The watchword the harbor lookout gives.\n---\n\n"
        f"The lookout's watchword is {token}.\n"
    )


def _wait_harness(control, harness_id: str, *, timeout_s: float = 300.0) -> None:
    """Poll the harness until READY; a *_FAILED status or the deadline fails the check."""
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        harness = control.get_harness(harnessId=harness_id)["harness"]
        status = harness["status"]
        if status == "READY":
            return
        if status.endswith("_FAILED"):
            raise AssertionError(
                f"harness reached {status!r} instead of READY: {harness.get('failureReason')!r}"
            )
        time.sleep(2)
    raise AssertionError(f"harness not READY after {timeout_s}s; last status {status!r}")


def _delete_harness(control, harness_id: str, *, timeout_s: float = 600.0) -> None:
    """Delete the harness and wait until it reads as not found; raise if it outlasts the deadline."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    requested = False
    while True:
        try:
            status = control.get_harness(harnessId=harness_id)["harness"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not requested and status in ("READY", "CREATE_FAILED", "UPDATE_FAILED"):
            try:
                control.delete_harness(harnessId=harness_id)
                requested = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"harness still {status!r} {timeout_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _invoke(data, harness_arn: str, skill_uri: str):
    """(events, error) of one invocation in a new session: the events streamed before any error,
    and the (code, message) of the stream's error, or None when the stream completed."""
    session_id = ("sim2real" + uuid.uuid4().hex + uuid.uuid4().hex)[:64]
    resp = data.invoke_harness(
        harnessArn=harness_arn,
        runtimeSessionId=session_id,
        skills=[{"s3": {"uri": skill_uri}}],
        messages=[{"role": "user", "content": [{"text": (
            f"Load the {_SKILL_NAME} skill with the skills tool, then tell me the watchword."
        )}]}],
    )
    events = []
    try:
        for event in resp["stream"]:
            events.append(event)
    except ClientError as exc:
        return events, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return events, None


def _tool_result_text(events) -> str:
    """Every text chunk streamed inside a toolResult delta, joined."""
    parts = []
    for event in events:
        delta = (event.get("contentBlockDelta") or {}).get("delta") or {}
        for item in delta.get("toolResult") or []:
            parts.append(item.get("text") or "")
    return "".join(parts)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InvokeHarness fetches an S3 skill with the harness execution role, not the caller: a role
    without S3 access fails the invocation naming that role even though the caller can read the
    skill, and once the role is granted access the skill's text reaches the agent.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-skills.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    bucket = ctx.unique_name("sim2real-agc-skill-")[:63].lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes without a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop_bucket() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=item["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop_bucket)
    token = "tern-" + uuid.uuid4().hex[:12]
    skill_key = f"skills/{_SKILL_NAME}/SKILL.md"
    s3.put_object(Bucket=bucket, Key=skill_key, Body=_skill_body(token).encode())
    skill_uri = f"s3://{bucket}/skills/{_SKILL_NAME}/"

    role_name = ctx.unique_name("sim2real-agc-skill-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    # Model invocation and the harness's own data plane only; no S3 permission yet.
    agent_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": "bedrock-agentcore:*", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="agent", PolicyDocument=json.dumps(agent_policy))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="agent"))

    # fixed-wait: IAM role propagation; no API reports when a new role becomes assumable, and the
    # harness assumes it only after CreateHarness returns.
    time.sleep(15)
    harness = None
    harness_name = ctx.unique_name("sim2realskill").replace("-", "")[:40]
    for attempt in range(10):
        try:
            harness = control.create_harness(
                harnessName=harness_name,
                executionRoleArn=role_arn,
                model={"bedrockModelConfig": {"modelId": _MODEL_ID}},
                tags={"sim2real": CHECK},
            )["harness"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable; nothing else is retried.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    harness_id, harness_arn = harness["harnessId"], harness["arn"]
    ctx.on_cleanup(lambda: _delete_harness(control, harness_id))
    # A harness id is its name, a hyphen and ten alphanumerics; its ARN names that id.
    assert re.fullmatch(re.escape(harness_name) + r"-[a-zA-Z0-9]{10}", harness_id), (
        f"harnessId of length {len(harness_id)} is not the harness name plus a 10-character suffix"
    )
    assert harness_arn == (
        f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:harness/{harness_id}"
    ), "the harness ARN does not name harness/<harnessId> in this account and Region"
    _wait_harness(control, harness_id)

    # The caller itself can read the skill, so a refusal cannot come from the caller's identity.
    own_read = s3.get_object(Bucket=bucket, Key=skill_key)["Body"].read().decode()
    assert token in own_read, "the caller could not read back the skill it wrote"

    events, error = _invoke(data, harness_arn, skill_uri)
    assert error is not None, f"a role without S3 access still ran the skill: {len(events)} events"
    code, message = error
    # The stream wraps S3's own denial; only the wrapper ahead of S3's text is graded exactly.
    envelope = (code, message.partition(": User: ")[0])
    assert envelope == (
        "runtimeClientError",
        "An error occurred (AccessDenied) when calling the ListObjectsV2 operation",
    ), f"denied skill fetch answered {error!r}"
    match = _DENIED_RE.match(message)
    assert match, f"denied skill fetch does not name an assumed-role principal: {message!r}"
    assert (match["account"], match["role"]) == (ctx.account, role_name), (
        f"the denied fetch names role {match['role']!r} of account {match['account']!r}, "
        "not the harness execution role"
    )
    assert "s3:ListBucket" in message and f'"arn:aws:s3:::{bucket}"' in message, (
        f"denied skill fetch does not name s3:ListBucket on the skill bucket: {message!r}"
    )

    # Restore: grant the role the documented S3 permissions on this bucket only.
    skills_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="skills", PolicyDocument=json.dumps(skills_policy))

    def _drop_skills_policy() -> None:
        _delete_harness(control, harness_id)  # the grant outlives the harness that uses it
        iam.delete_role_policy(RoleName=role_name, PolicyName="skills")

    ctx.on_cleanup(_drop_skills_policy)

    error = ("runtimeClientError", "")
    for attempt in range(8):
        events, error = _invoke(data, harness_arn, skill_uri)
        # IAM propagation: only an S3 denial of the role is waited through, list or read.
        if error is None or not (
            error[0] == "runtimeClientError" and _PROPAGATING_RE.match(error[1])
        ):
            break
        time.sleep(min(2 ** (attempt + 1), 16))
    assert error is None, f"the granted role's invocation still failed: {error!r}"
    fetched = _tool_result_text(events)
    assert f"The lookout's watchword is {token}." in fetched, (
        f"the skill text written to S3 never reached the agent; tool results were {fetched[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""sample-training-session-stream-stopped-session-rejected-with-conflict."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sample-training-session-stream-stopped-session-rejected-with-conflict"
GROUP = "session-state"
SERVICES = ["sagemakertrainingsessionruntime"]

_HUB_MODEL = "hub-content/SageMakerPublicHub/Model/openai-reasoning-gpt-oss-20b/3.43.2"
_TERMINAL_SESSION = {"Stopped", "Failed", "Expired"}
# How CreateTrainingSession refuses a role or inline policy that has not reached it yet.
_PROPAGATION_SIGNS = (
    "Could not assume execution role",
    "is not authorized to perform:",
    "The security token included in the request is invalid",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline of ``cap_s`` seconds, kept inside the time the runner leaves."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    return time.monotonic() + budget


def _session_status(sm, name: str) -> str:
    detail = sm.describe_training_session(TrainingSessionName=name)["TrainingSessionDetail"]
    return detail["TrainingSessionStatus"]


def _until_status(ctx, sm, name: str, wanted: set[str], cap_s: float = 300.0) -> str:
    """Polls the session until its status is one of ``wanted``; raises when time runs out."""
    deadline = _deadline(ctx, cap_s)
    while True:
        status = _session_status(sm, name)
        if status in wanted:
            return status
        assert time.monotonic() < deadline, (
            f"training session still {status!r}; waited for one of {sorted(wanted)}"
        )
        time.sleep(2)


def _retire_session(ctx, sm, name: str) -> None:
    """Stops the session if it still runs, deletes it and waits until it is gone."""
    try:
        status = _session_status(sm, name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    if status not in _TERMINAL_SESSION:
        sm.stop_training_session(TrainingSessionName=name)
        _until_status(ctx, sm, name, _TERMINAL_SESSION)
    sm.delete_training_session(TrainingSessionName=name)
    deadline = _deadline(ctx, 300.0)
    while True:
        try:
            _session_status(sm, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        assert time.monotonic() < deadline, "the deleted training session is still described"
        time.sleep(2)


def _start_session(ctx) -> str:
    """Creates a LoRA training session with its own role, bucket and package group; returns its name."""
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role_name = ctx.unique_name("sim2real-tss-strm-role-")
    bucket = ctx.unique_name("sim2real-tss-strm-out-")
    group = ctx.unique_name("sim2real-tss-strm-mpg-")
    session = ctx.unique_name("sim2real-tss-strm-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "training-session.sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    hub = f"arn:{partition}:sagemaker:{ctx.region}:aws"

    create_args = {"Bucket": bucket}
    # CreateBucket refuses an explicit LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)

    def _empty_and_drop_bucket() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_empty_and_drop_bucket, "NoSuchBucket"))

    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["sagemaker:DescribeHubContent"],
                "Resource": [
                    f"{hub}:hub/SageMakerPublicHub",
                    f"{hub}:hub-content/SageMakerPublicHub/Model/*",
                ],
            },
            {"Effect": "Allow", "Action": ["sagemaker:DescribeModelPackageGroup"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="tss-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tss-access"),
            "NoSuchEntity",
        )
    )

    group_arn = sm.create_model_package_group(ModelPackageGroupName=group, Tags=tag)[
        "ModelPackageGroupArn"
    ]

    def _drop_group() -> None:
        try:
            sm.delete_model_package_group(ModelPackageGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
        # SageMaker adds a lineage context for the group once a session uses it.
        for summary in sm.list_contexts(SourceUri=group_arn)["ContextSummaries"]:
            sm.delete_context(ContextName=summary["ContextName"])

    ctx.on_cleanup(_drop_group)

    # A new role and its inline policy reach the service late; retry only those refusals.
    # fixed-wait: IAM exposes no propagation state to poll; the bounded retry below decides.
    time.sleep(10)
    for attempt in range(10):
        try:
            sm.create_training_session(
                TrainingSessionName=session,
                LoraConfig={"Rank": 8, "Alpha": 16},
                RoleArn=role_arn,
                ModelConfig={"BaseModelArn": f"{hub}:{_HUB_MODEL}", "AcceptEula": True},
                OutputConfig={"S3Location": {"Path": f"s3://{bucket}/session/"}},
                ModelPackageGroupArn=group_arn,
                Tags=tag,
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            propagating = any(sign in msg for sign in _PROPAGATION_SIGNS)
            if attempt == 9 or not propagating:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _retire_session(ctx, sm, session))

    ready = _until_status(ctx, sm, session, {"Running"} | _TERMINAL_SESSION)
    assert ready == "Running", f"the new training session settled at {ready!r}, not 'Running'"
    return session


def _chat_body(max_tokens: int) -> bytes:
    return json.dumps({
        "model": "openai/gpt-oss-20b",
        "messages": [{"role": "user", "content": "Name one primary color."}],
        "max_tokens": max_tokens,
        "stream": True,
    }).encode()


def _open_stream(tsr, session: str, max_tokens: int):
    return tsr.sample_training_session_with_response_stream(
        trainingSessionName=session,
        contentType="application/json",
        accept="application/json",
        body=_chat_body(max_tokens),
    )


def _stream_when_backend_ready(tsr, session: str, max_tokens: int):
    """Opens the stream; a just-started session answers ConflictException until its GPUs serve."""
    for attempt in range(10):
        try:
            return _open_stream(tsr, session, max_tokens)
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "ConflictException":
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable: the open loop either returns or raises")


def _sse_events(response) -> list:
    """The ``data:`` payloads of the server-sent events the stream body carried, in order."""
    raw = response["body"].read()
    payloads = []
    for block in raw.decode("utf-8").split("\n\n"):
        for line in block.splitlines():
            if line.startswith("data:"):
                payloads.append(line[len("data:"):].strip())
    return payloads


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected the stopped session to refuse the stream, it returned {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A running session streams a chat completion as server-sent events that end in [DONE];
    once stopped, the same stream request is refused with a 409 ConflictException naming the state.
    """
    sm = ctx.client("sagemaker")
    tsr = ctx.client("sagemakertrainingsessionruntime")
    session = _start_session(ctx)
    cap = 12

    live = _stream_when_backend_ready(tsr, session, cap)
    assert live["contentType"].startswith("text/event-stream"), (
        f"the stream answered content type {live['contentType']!r}, expected text/event-stream"
    )
    payloads = _sse_events(live)
    assert payloads and payloads[-1] == "[DONE]", (
        f"the stream's last event was {payloads[-1:]!r} of {len(payloads)}, expected '[DONE]'"
    )
    chunks = [json.loads(p) for p in payloads[:-1]]
    assert chunks, "the stream carried no completion chunk before [DONE]"
    kinds = {c["object"] for c in chunks}
    assert kinds == {"chat.completion.chunk"}, f"stream chunk objects were {sorted(kinds)!r}"
    usage = [c["usage"] for c in chunks if c.get("usage")]
    assert usage, "no stream chunk reported token usage"
    completion = usage[-1]["completion_tokens"]
    assert 0 < completion <= cap, (
        f"the stream reported {completion!r} completion tokens for max_tokens={cap}"
    )

    sm.stop_training_session(TrainingSessionName=session)
    stopped = _until_status(ctx, sm, session, _TERMINAL_SESSION)
    assert stopped == "Stopped", f"StopTrainingSession left the session {stopped!r}, not 'Stopped'"

    got = _refusal(lambda: _open_stream(tsr, session, cap))
    want = ("ConflictException", "Session is in Stopped state and cannot accept requests", 409)
    assert got == want, f"streaming from a stopped session gave {got!r}, expected {want!r}"
    assert _session_status(sm, session) == "Stopped", "the refused stream moved the session out of Stopped"

    # Deleting a session outlasts the teardown budget, so the check retires its own session here.
    _retire_session(ctx, sm, session)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

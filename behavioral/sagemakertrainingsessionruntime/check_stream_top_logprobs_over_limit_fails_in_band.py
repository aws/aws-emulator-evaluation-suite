"""stream-top-logprobs-over-limit-fails-in-band."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-top-logprobs-over-limit-fails-in-band"
GROUP = "sampling-operations"
SERVICES = ["sagemakertrainingsessionruntime"]

# A public SageMaker hub model that training sessions accept as a base model.
_BASE_MODEL = "hub-content/SageMakerPublicHub/Model/openai-reasoning-gpt-oss-20b/3.43.2"
_SERVED_MODEL = "openai/gpt-oss-20b"
_TOP_LOGPROBS_MAX = 20
_MAX_TOKENS = 2
_SESSION_ENDED = {"Stopped", "Failed", "Expired"}
# How CreateTrainingSession answers while a new role or its inline policy is still propagating.
_ROLE_NOT_READY = ("Could not assume execution role", "is not authorized to perform")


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


def _deadline(ctx, wanted_s: float) -> float:
    """A monotonic deadline ``wanted_s`` away, kept inside the time the runner leaves."""
    left = ctx.time_left()
    span = wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))
    return time.monotonic() + span


def _session_status(sm, name: str) -> str:
    detail = sm.describe_training_session(TrainingSessionName=name)["TrainingSessionDetail"]
    return detail["TrainingSessionStatus"]


def _wait_for_status(ctx, sm, name: str, wanted: set, wait_s: float = 420.0) -> str:
    until = _deadline(ctx, wait_s)
    while True:
        status = _session_status(sm, name)
        if status in wanted:
            return status
        assert time.monotonic() < until, f"session is {status!r}, never reached {sorted(wanted)!r}"
        time.sleep(2)


def _end_session(ctx, sm, name: str) -> None:
    """Stops the session when it still runs, deletes it and waits until it no longer describes."""
    try:
        status = _session_status(sm, name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    if status not in _SESSION_ENDED:
        sm.stop_training_session(TrainingSessionName=name)
        _wait_for_status(ctx, sm, name, _SESSION_ENDED)
    sm.delete_training_session(TrainingSessionName=name)
    until = _deadline(ctx, 300.0)
    while True:
        try:
            _session_status(sm, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        assert time.monotonic() < until, "the deleted training session still describes"
        time.sleep(2)


def _running_session(ctx) -> str:
    """Opens a LoRA session on its own role, output bucket and package group; returns its name."""
    iam, s3, sm = ctx.client("iam"), ctx.client("s3"), ctx.client("sagemaker")
    label = [{"Key": "sim2real", "Value": CHECK}]
    role_name = ctx.unique_name("sim2real-tslim-role-")
    bucket = ctx.unique_name("sim2real-tslim-out-").lower()
    group = ctx.unique_name("sim2real-tslim-grp-")
    session = ctx.unique_name("sim2real-tslim-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "training-session.sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=label
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    public_hub = f"arn:{partition}:sagemaker:{ctx.region}:aws"

    bucket_args = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint that names us-east-1.
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)

    def _empty_then_delete_bucket() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_empty_then_delete_bucket, "NoSuchBucket"))

    grants = {"Version": "2012-10-17", "Statement": [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
        },
        {
            "Effect": "Allow",
            "Action": ["sagemaker:DescribeHubContent"],
            "Resource": [
                f"{public_hub}:hub/SageMakerPublicHub",
                f"{public_hub}:hub-content/SageMakerPublicHub/Model/*",
            ],
        },
        {"Effect": "Allow", "Action": ["sagemaker:DescribeModelPackageGroup"], "Resource": "*"},
    ]}
    iam.put_role_policy(
        RoleName=role_name, PolicyName="session-grants", PolicyDocument=json.dumps(grants)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="session-grants"),
        "NoSuchEntity",
    ))

    group_arn = sm.create_model_package_group(ModelPackageGroupName=group, Tags=label)[
        "ModelPackageGroupArn"
    ]

    def _delete_group_and_lineage() -> None:
        try:
            sm.delete_model_package_group(ModelPackageGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
        # A session publishing to the group leaves a lineage context the group delete keeps.
        for page in sm.get_paginator("list_contexts").paginate(SourceUri=group_arn):
            for summary in page["ContextSummaries"]:
                sm.delete_context(ContextName=summary["ContextName"])

    ctx.on_cleanup(_delete_group_and_lineage)

    # fixed-wait: IAM reports no propagation state; the bounded retry below decides.
    time.sleep(10)
    for attempt in range(10):
        try:
            sm.create_training_session(
                TrainingSessionName=session,
                LoraConfig={"Rank": 8, "Alpha": 16},
                RoleArn=role_arn,
                ModelConfig={"BaseModelArn": f"{public_hub}:{_BASE_MODEL}", "AcceptEula": True},
                OutputConfig={"S3Location": {"Path": f"s3://{bucket}/session/"}},
                ModelPackageGroupArn=group_arn,
                Tags=label,
            )
            break
        except ClientError as exc:
            message = exc.response["Error"]["Message"]
            if attempt == 9 or not any(sign in message for sign in _ROLE_NOT_READY):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _end_session(ctx, sm, session))

    status = _wait_for_status(ctx, sm, session, {"Running"} | _SESSION_ENDED)
    assert status == "Running", f"the new training session settled at {status!r}, not 'Running'"
    return session


def _chat_request(top_logprobs: int) -> bytes:
    return json.dumps({
        "model": _SERVED_MODEL,
        "messages": [{"role": "user", "content": "Pick a colour."}],
        "max_tokens": _MAX_TOKENS,
        "stream": True,
        "logprobs": True,
        "top_logprobs": top_logprobs,
    }).encode()


def _stream_events(tsr, session: str, body: bytes) -> tuple:
    """(HTTP status, content type, decoded events before [DONE]) of one stream request.

    A session that has just reached Running answers ConflictException until its model serves.
    """
    for attempt in range(10):
        try:
            answer = tsr.sample_training_session_with_response_stream(
                trainingSessionName=session, contentType="application/json",
                accept="application/json", body=body,
            )
            break
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "ConflictException":
                raise
            time.sleep(min(2 ** attempt, 15))
    events = [
        line[len("data:"):].strip()
        for line in answer["body"].read().decode("utf-8").splitlines()
        if line.startswith("data:")
    ]
    assert events and events[-1] == "[DONE]", f"the stream ended with {events[-1:]!r}"
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    return status, answer["contentType"], [json.loads(event) for event in events[:-1]]


def _alternative_widths(events: list) -> list:
    return sorted({
        len(entry["top_logprobs"])
        for event in events
        for choice in event.get("choices", [])
        if choice.get("logprobs")
        for entry in choice["logprobs"]["content"]
    })


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """top_logprobs of 20 streams 20 alternatives per token; 21 still answers 200, but the stream
    carries only an error event naming the limit, and no completion chunk.

    Reference: https://docs.aws.amazon.com/sagemakertrainingsession/latest/APIReference/API_SampleTrainingSessionWithResponseStream.html
    """
    sm = ctx.client("sagemaker")
    tsr = ctx.client("sagemakertrainingsessionruntime")
    session = _running_session(ctx)

    status, content_type, at_limit = _stream_events(tsr, session, _chat_request(_TOP_LOGPROBS_MAX))
    assert (status, content_type.split(";")[0]) == (200, "text/event-stream"), (
        f"the stream at the limit answered {status} {content_type!r}"
    )
    widths = _alternative_widths(at_limit)
    assert widths == [_TOP_LOGPROBS_MAX], (
        f"top_logprobs={_TOP_LOGPROBS_MAX} streamed per-token alternative counts {widths!r}"
    )
    usage = [event["usage"]["completion_tokens"] for event in at_limit if event.get("usage")]
    assert usage and usage[-1] == _MAX_TOKENS, f"the stream at the limit reported usage {usage!r}"

    over = _TOP_LOGPROBS_MAX + 1
    status, content_type, past_limit = _stream_events(tsr, session, _chat_request(over))
    assert (status, content_type.split(";")[0]) == (200, "text/event-stream"), (
        f"the stream past the limit answered {status} {content_type!r}"
    )
    want = {
        "message": (
            f"Requested sample logprobs of {over}, which is greater than max allowed: "
            f"{_TOP_LOGPROBS_MAX} (parameter=logprobs, value={over})"
        ),
        "type": "BadRequestError",
        "param": "logprobs",
        "code": 400,
    }
    assert past_limit == [{"error": want}], (
        f"top_logprobs={over} streamed {past_limit!r}, expected the one error event {want!r}"
    )

    assert _session_status(sm, session) == "Running", "the refused request moved the session"
    _, _, again = _stream_events(tsr, session, _chat_request(_TOP_LOGPROBS_MAX))
    widths = _alternative_widths(again)
    assert widths == [_TOP_LOGPROBS_MAX], (
        f"after the refusal, top_logprobs={_TOP_LOGPROBS_MAX} streamed alternative counts {widths!r}"
    )

    # Deleting a session outlasts the cleanup budget, so the check ends its session itself.
    _end_session(ctx, sm, session)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

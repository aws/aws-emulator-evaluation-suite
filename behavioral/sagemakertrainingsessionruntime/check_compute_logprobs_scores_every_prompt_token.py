"""compute-logprobs-scores-every-prompt-token."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compute-logprobs-scores-every-prompt-token"
GROUP = "sampling-operations"
SERVICES = ["sagemakertrainingsessionruntime"]

_HUB_MODEL = "hub-content/SageMakerPublicHub/Model/openai-reasoning-gpt-oss-20b/3.43.2"
_TOKENS = [464, 3290, 4062, 318, 257, 1332]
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

    role_name = ctx.unique_name("sim2real-tss-lgp-role-")
    bucket = ctx.unique_name("sim2real-tss-lgp-out-")
    group = ctx.unique_name("sim2real-tss-lgp-mpg-")
    session = ctx.unique_name("sim2real-tss-lgp-")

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


def _submit_when_backend_ready(tsr, session: str, config: dict) -> str:
    """Submits an operation; a just-started session answers ConflictException until its GPUs serve."""
    for attempt in range(10):
        try:
            return tsr.execute_sampling_operation(
                trainingSessionName=session, operationConfig=config
            )["operationId"]
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "ConflictException":
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable: the submit loop either returns or raises")


def _finished_result(ctx, tsr, session: str, operation_id: str) -> dict:
    deadline = _deadline(ctx, 240.0)
    while True:
        result = tsr.get_sampling_operation_result(
            trainingSessionName=session, operationId=operation_id
        )
        if result["status"] in ("Completed", "Failed", "Skipped"):
            return result
        assert time.monotonic() < deadline, f"sampling operation still {result['status']!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """computeLogprobs scores every prompt token: one entry per token, null for the first token,
    which has no context, and a finite non-positive log-probability for each later one.
    """
    sm = ctx.client("sagemaker")
    tsr = ctx.client("sagemakertrainingsessionruntime")
    session = _start_session(ctx)
    split = 2

    def _config(*chunks: list) -> dict:
        return {
            "computeLogprobs": {
                "prompt": {"chunks": [{"tokens": list(c), "type": "encoded_text"} for c in chunks]}
            }
        }

    whole_id = _submit_when_backend_ready(tsr, session, _config(_TOKENS))
    whole = _finished_result(ctx, tsr, session, whole_id)
    assert whole["status"] == "Completed", (
        f"computeLogprobs ended {whole['status']!r}: {whole.get('errorDetails')!r}"
    )
    scores = whole["operationResult"]["computeLogprobs"]["logprobs"]
    assert len(scores) == len(_TOKENS), (
        f"computeLogprobs returned {len(scores)} values for a {len(_TOKENS)}-token prompt"
    )
    assert scores[0] is None, f"the first token was scored {scores[0]!r}; it has no context"
    later = scores[1:]
    assert all(isinstance(s, float) and math.isfinite(s) and s <= 0.0 for s in later), (
        f"later tokens were not finite non-positive log-probabilities: {later!r}"
    )
    assert any(s < 0.0 for s in later), (
        f"every later token was scored as certain (0.0), so nothing reflects the prompt: {later!r}"
    )

    pieces_id = _submit_when_backend_ready(
        tsr, session, _config(_TOKENS[:split], _TOKENS[split:])
    )
    pieces = _finished_result(ctx, tsr, session, pieces_id)
    assert pieces["status"] == "Completed", (
        f"computeLogprobs over two chunks ended {pieces['status']!r}: {pieces.get('errorDetails')!r}"
    )
    chunked = pieces["operationResult"]["computeLogprobs"]["logprobs"]
    assert len(chunked) == len(_TOKENS) and chunked[0] is None, (
        f"two chunks totalling {len(_TOKENS)} tokens were scored as {chunked!r}"
    )
    assert all(isinstance(s, float) and math.isfinite(s) and s <= 0.0 for s in chunked[1:]), (
        f"the two-chunk prompt's later tokens were not log-probabilities: {chunked[1:]!r}"
    )
    # Both runs score the same token sequence, so splitting it into chunks leaves each score intact.
    assert all(
        math.isclose(c, w, rel_tol=0.05, abs_tol=0.05) for c, w in zip(chunked[1:], later)
    ), f"the same tokens scored {chunked[1:]!r} over two chunks but {later!r} as one"

    # Deleting a session outlasts the teardown budget, so the check retires its own session here.
    _retire_session(ctx, sm, session)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

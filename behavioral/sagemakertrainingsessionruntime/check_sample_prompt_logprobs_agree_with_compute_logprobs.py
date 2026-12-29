"""sample-prompt-logprobs-agree-with-compute-logprobs."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sample-prompt-logprobs-agree-with-compute-logprobs"
GROUP = "sampling-operations"
SERVICES = ["sagemakertrainingsessionruntime"]

_BASE_MODEL = "hub-content/SageMakerPublicHub/Model/openai-reasoning-gpt-oss-20b/3.43.2"
_PROMPT = [12194, 11, 1495, 382, 261, 4705]
_SETTLED_SESSION = {"Running", "Stopped", "Failed"}
_ROLE_NOT_READY = (
    "Could not assume execution role",
    "is not authorized to perform:",
    "The security token included in the request is invalid",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failed delete raises, only ``not_found`` codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 30.0))


def _status_of(sm, session: str) -> str:
    return sm.describe_training_session(TrainingSessionName=session)["TrainingSessionDetail"][
        "TrainingSessionStatus"
    ]


def _await_status(ctx, sm, session: str, wanted: set, cap_s: float = 600.0) -> str:
    """Reads the session status until it is in ``wanted``; raises when the deadline passes."""
    deadline = _deadline(ctx, cap_s)
    while True:
        status = _status_of(sm, session)
        if status in wanted:
            return status
        assert time.monotonic() < deadline, f"session still {status!r}, wanted {sorted(wanted)!r}"
        time.sleep(2)


def _dispose_session(ctx, sm, session: str) -> None:
    """Stops a live session, deletes it, and reads until DescribeTrainingSession no longer finds it."""
    try:
        status = _status_of(sm, session)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    if status not in _SETTLED_SESSION - {"Running"}:
        sm.stop_training_session(TrainingSessionName=session)
        _await_status(ctx, sm, session, _SETTLED_SESSION - {"Running"})
    sm.delete_training_session(TrainingSessionName=session)
    deadline = _deadline(ctx, 300.0)
    while True:
        try:
            _status_of(sm, session)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        assert time.monotonic() < deadline, f"session {session!r} still described after delete"
        time.sleep(2)


def _running_session(ctx) -> tuple:
    """A LoRA session on its own role, output bucket and package group; returns (name, group ARN)."""
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")
    label = [{"Key": "sim2real", "Value": CHECK}]
    role = ctx.unique_name("sim2real-tsr-plp-role-")
    bucket = ctx.unique_name("sim2real-tsr-plp-out-")
    group = ctx.unique_name("sim2real-tsr-plp-grp-")
    session = ctx.unique_name("sim2real-tsr-plp-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "training-session.sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=label
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    public_hub = f"arn:{partition}:sagemaker:{ctx.region}:aws"

    bucket_args = {"Bucket": bucket}
    # An explicit LocationConstraint is refused only for us-east-1.
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)

    def _purge_bucket() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_purge_bucket, "NoSuchBucket"))

    grants = {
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
                    f"{public_hub}:hub/SageMakerPublicHub",
                    f"{public_hub}:hub-content/SageMakerPublicHub/Model/*",
                ],
            },
            {"Effect": "Allow", "Action": ["sagemaker:DescribeModelPackageGroup"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="session-grants", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="session-grants"),
                  "NoSuchEntity")
    )

    group_arn = sm.create_model_package_group(ModelPackageGroupName=group, Tags=label)[
        "ModelPackageGroupArn"
    ]

    def _drop_group() -> None:
        try:
            sm.delete_model_package_group(ModelPackageGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
        # The service registers a lineage context for a group a session writes to.
        for summary in sm.list_contexts(SourceUri=group_arn)["ContextSummaries"]:
            sm.delete_context(ContextName=summary["ContextName"])

    ctx.on_cleanup(_drop_group)
    assert group_arn.endswith(f":model-package-group/{group}"), (
        f"CreateModelPackageGroup returned an ARN of {len(group_arn)} chars not ending in the group name"
    )

    # A just-created role is not assumable at once; only its propagation refusals are retried.
    for attempt in range(10):
        try:
            sm.create_training_session(
                TrainingSessionName=session,
                LoraConfig={"Rank": 8, "Alpha": 16},
                RoleArn=role_arn,
                ModelConfig={"BaseModelArn": f"{public_hub}:{_BASE_MODEL}", "AcceptEula": True},
                OutputConfig={"S3Location": {"Path": f"s3://{bucket}/run/"}},
                ModelPackageGroupArn=group_arn,
                Tags=label,
            )
            break
        except ClientError as exc:
            text = exc.response["Error"]["Message"]
            if attempt == 9 or not any(sign in text for sign in _ROLE_NOT_READY):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _dispose_session(ctx, sm, session))

    settled = _await_status(ctx, sm, session, _SETTLED_SESSION)
    assert settled == "Running", f"the training session settled at {settled!r}, not 'Running'"
    return session, group_arn


def _submit(tsr, session: str, config: dict):
    """Submits a sampling operation; the warm-up ConflictException of a fresh session is retried."""
    for attempt in range(10):
        try:
            return tsr.execute_sampling_operation(trainingSessionName=session, operationConfig=config)
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "ConflictException":
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the submit loop ended without a result")


def _terminal_result(ctx, tsr, session: str, op_id: str) -> dict:
    """Reads GetSamplingOperationResult until the operation leaves Pending and InProgress."""
    deadline = _deadline(ctx, 240.0)
    while True:
        got = tsr.get_sampling_operation_result(trainingSessionName=session, operationId=op_id)
        if got["status"] not in ("Pending", "InProgress"):
            return got
        assert time.monotonic() < deadline, f"sampling operation still {got['status']!r}"
        time.sleep(2)


def _completed(ctx, tsr, session: str, config: dict, *, first: bool = False) -> dict:
    if first:
        op_id = _submit(tsr, session, config)["operationId"]
    else:
        op_id = tsr.execute_sampling_operation(trainingSessionName=session, operationConfig=config)[
            "operationId"
        ]
    result = _terminal_result(ctx, tsr, session, op_id)
    assert result["status"] == "Completed", (
        f"{sorted(config)!r} ended {result['status']!r}: {result.get('errorDetails')!r}"
    )
    return result["operationResult"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """includePromptLogprobs scores every prompt token after the first, with top-k rows ranked best
    first, and those scores agree with computeLogprobs on the same prompt; without it none return.
    """
    tsr = ctx.client("sagemakertrainingsessionruntime")
    session, _ = _running_session(ctx)
    prompt = {"chunks": [{"tokens": list(_PROMPT), "type": "encoded_text"}]}
    plain = {"prompt": prompt, "numSamples": 1, "samplingParams": {"maxTokens": 512, "temperature": 0.0}}

    bare = _completed(ctx, tsr, session, {"sample": plain}, first=True)["sample"]
    assert "promptLogprobs" not in bare and "topkPromptLogprobs" not in bare, (
        f"a sample without includePromptLogprobs returned {sorted(bare)!r}"
    )

    scored = _completed(
        ctx, tsr, session,
        {"sample": {**plain, "includePromptLogprobs": True, "topkPromptLogprobs": 2}},
    )["sample"]
    lps = scored["promptLogprobs"]
    rows = scored["topkPromptLogprobs"]
    assert len(lps) == len(_PROMPT) - 1, f"{len(lps)} prompt logprobs for a {len(_PROMPT)}-token prompt"
    assert len(rows) == len(lps), f"{len(rows)} top-k rows beside {len(lps)} prompt logprobs"
    matched = 0
    for pos, (row, lp) in enumerate(zip(rows, lps)):
        assert len(row) == 2, f"top-k row {pos} held {len(row)} entries for topkPromptLogprobs=2"
        assert row[0]["logprob"] >= row[1]["logprob"], f"top-k row {pos} is not ranked: {row!r}"
        assert math.isfinite(lp) and lp <= row[0]["logprob"] + 1e-4, (
            f"prompt token {pos + 1} scored {lp!r} above the best candidate {row[0]!r}"
        )
        for cand in row:
            if cand["tokenId"] == _PROMPT[pos + 1]:
                matched += 1
                assert abs(cand["logprob"] - lp) < 1e-4, (
                    f"prompt token {pos + 1} scored {lp!r} but its top-k entry says {cand['logprob']!r}"
                )
    assert matched >= 1, "no prompt token appeared among its position's top-2 candidates"

    whole = _completed(ctx, tsr, session, {"computeLogprobs": {"prompt": prompt}})
    scores = whole["computeLogprobs"]["logprobs"]
    assert len(scores) == len(_PROMPT) and scores[0] is None, (
        f"computeLogprobs gave {len(scores)} scores, first {scores[:1]!r}"
    )
    gaps = [abs(a - b) for a, b in zip(scores[1:], lps)]
    assert max(gaps) < 0.05, (
        f"sample's prompt logprobs and computeLogprobs disagree by up to {max(gaps)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

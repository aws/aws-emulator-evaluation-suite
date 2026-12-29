"""sampling-operation-id-unknown-to-training-result-lookup."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sampling-operation-id-unknown-to-training-result-lookup"
GROUP = "operation-namespaces"
SERVICES = ["sagemakertrainingsessionruntime"]

_MODEL_CONTENT = "hub-content/SageMakerPublicHub/Model/openai-reasoning-gpt-oss-20b/3.43.2"
_PROMPT = [1820, 4320, 374, 6437, 13]
_SESSION_DONE = {"Stopped", "Failed", "Expired"}
_RESULT_DONE = {"Completed", "Failed", "Skipped"}
_OPERATION_ID = re.compile(r"[a-zA-Z0-9-]{1,64}")
# Refusals CreateTrainingSession gives while a new role or its policy is still propagating.
_ROLE_NOT_READY = (
    "Could not assume execution role",
    "is not authorized to perform:",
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the lookup was expected to be refused but returned {answer!r}")


def _until(ctx, cap_s: float) -> float:
    """A monotonic deadline of at most ``cap_s`` seconds inside the time the runner leaves."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _status_of(sm, name: str) -> str:
    return sm.describe_training_session(TrainingSessionName=name)["TrainingSessionDetail"][
        "TrainingSessionStatus"
    ]


def _await_status(ctx, sm, name: str, wanted: set[str], cap_s: float = 300.0) -> str:
    deadline, pause = _until(ctx, cap_s), 1.0
    while True:
        status = _status_of(sm, name)
        if status in wanted or time.monotonic() >= deadline:
            return status
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _end_session(ctx, sm, name: str) -> None:
    """Stops the session when it still runs, deletes it and waits until it no longer describes."""
    try:
        status = _status_of(sm, name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    if status not in _SESSION_DONE:
        sm.stop_training_session(TrainingSessionName=name)
        status = _await_status(ctx, sm, name, _SESSION_DONE)
        assert status in _SESSION_DONE, f"the stopped session is still {status!r}"
    sm.delete_training_session(TrainingSessionName=name)
    deadline, pause = _until(ctx, 300.0), 1.0
    while time.monotonic() < deadline:
        try:
            _status_of(sm, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    raise AssertionError("the deleted training session still describes")


def _open_session(ctx) -> str:
    """Creates a LoRA training session on its own role, bucket and model package group."""
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    role_name = ctx.unique_name("sim2real-behav-stsr-ns-role-")
    bucket = ctx.unique_name("sim2real-behav-stsr-ns-")
    group = ctx.unique_name("sim2real-behav-stsr-ns-grp-")
    session = ctx.unique_name("sim2real-behav-stsr-ns-")

    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "training-session.sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume), Tags=labels
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    public_hub = f"arn:{partition}:sagemaker:{ctx.region}:aws"

    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)

    def _clear_bucket() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_clear_bucket, "NoSuchBucket"))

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
    iam.put_role_policy(RoleName=role_name, PolicyName="session-grants", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="session-grants"),
            "NoSuchEntity",
        )
    )

    group_arn = sm.create_model_package_group(ModelPackageGroupName=group, Tags=labels)[
        "ModelPackageGroupArn"
    ]

    def _drop_group() -> None:
        try:
            sm.delete_model_package_group(ModelPackageGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
        # A lineage context SageMaker adds for the group outlives the group's delete.
        for found in sm.list_contexts(SourceUri=group_arn)["ContextSummaries"]:
            sm.delete_context(ContextName=found["ContextName"])

    ctx.on_cleanup(_drop_group)

    for attempt in range(10):
        try:
            sm.create_training_session(
                TrainingSessionName=session,
                LoraConfig={"Rank": 8, "Alpha": 16},
                RoleArn=role_arn,
                ModelConfig={"BaseModelArn": f"{public_hub}:{_MODEL_CONTENT}", "AcceptEula": True},
                OutputConfig={"S3Location": {"Path": f"s3://{bucket}/run/"}},
                ModelPackageGroupArn=group_arn,
                Tags=labels,
            )
            break
        except ClientError as exc:
            text = exc.response["Error"]["Message"]
            if attempt == 9 or not any(sign in text for sign in _ROLE_NOT_READY):
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    ctx.on_cleanup(lambda: _end_session(ctx, sm, session))

    status = _await_status(ctx, sm, session, {"Running"} | _SESSION_DONE)
    assert status == "Running", f"the training session settled at {status!r}, not 'Running'"
    return session


def _submit_sample(tsr, session: str) -> str:
    """Submits one short sampling operation; a fresh session answers ConflictException until it serves."""
    config = {
        "sample": {
            "prompt": {"chunks": [{"tokens": list(_PROMPT), "type": "encoded_text"}]},
            "numSamples": 1,
            "samplingParams": {"maxTokens": 512},
        }
    }
    for attempt in range(10):
        try:
            return tsr.execute_sampling_operation(trainingSessionName=session, operationConfig=config)[
                "operationId"
            ]
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "ConflictException":
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("no sampling operation was accepted")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A sampling operation's id resolves only through GetSamplingOperationResult: the training lookup
    answers ResourceNotFoundException for it on the same live session.
    """
    sm = ctx.client("sagemaker")
    tsr = ctx.client("sagemakertrainingsessionruntime")
    session = _open_session(ctx)

    operation_id = _submit_sample(tsr, session)
    assert isinstance(operation_id, str) and _OPERATION_ID.fullmatch(operation_id), (
        f"ExecuteSamplingOperation returned operationId {operation_id!r}, not 1 to 64 of [a-zA-Z0-9-]"
    )
    deadline, pause = _until(ctx, 240.0), 1.0
    while True:
        result = tsr.get_sampling_operation_result(trainingSessionName=session, operationId=operation_id)
        if result["status"] in _RESULT_DONE or time.monotonic() >= deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert result["status"] == "Completed", (
        f"the sampling operation ended {result['status']!r}: {result.get('errorDetails')!r}"
    )
    sequences = result["operationResult"]["sample"]["sequences"]
    assert len(sequences) == 1 and sequences[0]["tokenUsage"]["prefill"] == len(_PROMPT), (
        f"the completed sample carried {sequences!r}"
    )

    got = _refusal(
        lambda: tsr.get_training_operation_result(trainingSessionName=session, operationId=operation_id)
    )
    want = ("ResourceNotFoundException", f"Operation not found: {operation_id}")
    assert got == want, f"the training lookup of a sampling operation's id gave {got!r}, expected {want!r}"

    again = tsr.get_sampling_operation_result(trainingSessionName=session, operationId=operation_id)
    assert again["status"] == "Completed", (
        f"the sampling operation reads {again['status']!r} after the refused lookup"
    )

    # A session's delete outlasts the cleanup budget, so the check ends its own session here.
    _end_session(ctx, sm, session)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

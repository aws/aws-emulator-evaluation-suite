"""stream-reports-session-not-found-once-training-session-deleted."""

from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-reports-session-not-found-once-training-session-deleted"
GROUP = "session-lifecycle"
SERVICES = ["sagemakertrainingsessionruntime"]

_HUB_MODEL = "hub-content/SageMakerPublicHub/Model/openai-reasoning-gpt-oss-20b/3.43.2"
_STREAM_BODY = b"{}"
_SAMPLE = {
    "sample": {
        "prompt": {"chunks": [{"tokens": [9906, 11, 1917], "type": "encoded_text"}]},
        "numSamples": 1,
        "samplingParams": {"maxTokens": 512},
    }
}
# An account id and Region appended to a name, as a not-found message may carry them.
_ACCOUNT_REGION = re.compile(r"-\d{12}-[a-z]{2}(?:-[a-z]+)+-\d+\b")
# A just-created execution role is briefly refused in one of these shapes before it propagates.
_ROLE_NOT_YET_USABLE = ("Could not assume", "security token", "InvalidAccessKeyId")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _anonymised(refusal: tuple[str, str], **names: str) -> tuple[str, str]:
    """The refusal with each named value, and any account-and-Region suffix, as a placeholder."""
    code, message = refusal
    for label, value in names.items():
        message = message.replace(value, f"<{label}>")
    return code, _ACCOUNT_REGION.sub("-<account>-<region>", message)


def _session_status(sm, name: str) -> str:
    detail = sm.describe_training_session(TrainingSessionName=name)["TrainingSessionDetail"]
    return detail["TrainingSessionStatus"]


def _await_status(sm, name: str, wanted: set[str], budget_s: float = 600.0) -> str:
    """Reads the session's status until it is one of ``wanted``, backing off from 2 s to 10 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = _session_status(sm, name)
        if status in wanted:
            return status
        assert time.monotonic() < deadline, (
            f"training session still {status!r} after {budget_s:.0f}s, waiting for {sorted(wanted)}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _await_gone(sm, name: str, budget_s: float = 600.0) -> tuple[str, str]:
    """Reads the session until DescribeTrainingSession refuses it; returns that refusal."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = _session_status(sm, name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        assert time.monotonic() < deadline, (
            f"deleted training session still readable as {status!r} after {budget_s:.0f}s"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _stop_session(sm, name: str) -> None:
    try:
        sm.stop_training_session(TrainingSessionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    _await_status(sm, name, {"Stopped"})


def _delete_session(sm, name: str) -> None:
    try:
        sm.delete_training_session(TrainingSessionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    _await_gone(sm, name)


def _remove_group(sm, group: str, group_arn: str) -> None:
    """Deletes the model package group and any lineage context SageMaker made for it."""
    try:
        sm.delete_model_package_group(ModelPackageGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    for summary in sm.list_contexts(SourceUri=group_arn)["ContextSummaries"]:
        sm.delete_context(ContextName=summary["ContextName"])


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A stream request naming a live session reaches its body validation, while a never-created
    name is refused as missing; once stopped it is refused as a conflict, once deleted as missing.
    A finished sample stays readable until the delete, and only under the session that ran it."""
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("sagemaker")
    runtime = ctx.client(
        "sagemakertrainingsessionruntime", config=Config(parameter_validation=False)
    )
    role_name = ctx.unique_name("sim2real-tsr-life-")
    bucket = ctx.unique_name("sim2real-tsr-life-")
    group = ctx.unique_name("sim2real-tsr-life-")
    session = ctx.unique_name("sim2real-tsr-life-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "training-session.sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=marker
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_shape = rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}"
    assert re.fullmatch(role_shape, role_arn), (
        f"CreateRole returned an ARN of an unexpected shape ({len(role_arn)} characters)"
    )
    partition = role_arn.split(":")[1]
    public_hub = f"arn:{partition}:sagemaker:{ctx.region}:aws"

    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    group_arn = sm.create_model_package_group(ModelPackageGroupName=group, Tags=marker)[
        "ModelPackageGroupArn"
    ]
    ctx.on_cleanup(lambda: _remove_group(sm, group, group_arn))
    group_shape = rf"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:model-package-group/"
    assert re.fullmatch(group_shape + re.escape(group), group_arn, re.IGNORECASE), (
        f"CreateModelPackageGroup returned an ARN of unexpected shape ({len(group_arn)} characters)"
    )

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
                "Action": ["sagemaker:DescribeModelPackageGroup"],
                "Resource": group_arn,
            },
            {
                "Effect": "Allow",
                "Action": ["sagemaker:DescribeHubContent"],
                "Resource": [
                    f"{public_hub}:hub/SageMakerPublicHub",
                    f"{public_hub}:hub-content/SageMakerPublicHub/Model/*",
                ],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="session", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="session"),
            "NoSuchEntity",
        )
    )

    for attempt in range(10):
        try:
            sm.create_training_session(
                TrainingSessionName=session,
                RoleArn=role_arn,
                LoraConfig={"Rank": 8, "Alpha": 16},
                ModelConfig={"BaseModelArn": f"{public_hub}:{_HUB_MODEL}", "AcceptEula": True},
                OutputConfig={"S3Location": {"Path": f"s3://{bucket}/session/"}},
                ModelPackageGroupArn=group_arn,
                Tags=marker,
            )
            break
        except ClientError as exc:
            text = exc.response["Error"]["Message"]
            if attempt == 9 or not any(shape in text for shape in _ROLE_NOT_YET_USABLE):
                raise
            time.sleep(min(2.0**attempt, 20.0))
    # Registered before the stop, so LIFO stops the session first and deletes it after.
    ctx.on_cleanup(lambda: _delete_session(sm, session))
    ctx.on_cleanup(lambda: _stop_session(sm, session))

    status = _await_status(sm, session, {"Running", "Failed", "Stopped"})
    assert status == "Running", f"expected the training session to reach Running, got {status!r}"

    # A session reports Running before its backend takes work; it answers ConflictException
    # until then, so the first submission is retried a bounded number of times.
    operation_id = None
    for attempt in range(10):
        try:
            operation_id = runtime.execute_sampling_operation(
                trainingSessionName=session, operationConfig=_SAMPLE
            )["operationId"]
            break
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] != "ConflictException":
                raise
            time.sleep(min(2.0**attempt, 15.0))
    assert isinstance(operation_id, str) and re.fullmatch(r"[A-Za-z0-9-]{1,64}", operation_id), (
        f"ExecuteSamplingOperation returned an operationId of an unexpected shape: "
        f"{type(operation_id).__name__} of length {len(operation_id or '')}"
    )
    deadline = time.monotonic() + 300.0
    while True:
        result = runtime.get_sampling_operation_result(
            trainingSessionName=session, operationId=operation_id
        )
        if result["status"] not in ("Pending", "InProgress"):
            break
        assert time.monotonic() < deadline, f"sample still {result['status']!r} after 300s"
        time.sleep(2)
    assert result["status"] == "Completed", (
        f"expected the sample on the running session to complete, got {result['status']!r}: "
        f"{result.get('errorDetails')!r}"
    )
    sequences = result["operationResult"]["sample"]["sequences"]
    assert len(sequences) == 1 and sequences[0]["tokens"], (
        f"expected one non-empty generated sequence, got {len(sequences)} "
        f"with token counts {[len(s['tokens']) for s in sequences]}"
    )

    # The operation belongs to its session: the same id under another session name is absent.
    stranger = ctx.unique_name("sim2real-tsr-life-")
    got = _anonymised(
        _refusal(
            lambda: runtime.get_sampling_operation_result(
                trainingSessionName=stranger, operationId=operation_id
            )
        ),
        operation=operation_id,
    )
    assert got == ("ResourceNotFoundException", "Sample request not found: <operation>"), (
        f"reading the sample under a session that never ran it gave {got!r}"
    )

    def stream(name: str = session):
        return runtime.sample_training_session_with_response_stream(
            trainingSessionName=name, contentType="application/json", body=_STREAM_BODY
        )

    # Live: the session is found and its model server validates the body.
    got = _refusal(stream)
    assert got == ("ValidationException", "model is required"), (
        f"streaming to the running session with a body that names no model gave {got!r}"
    )
    # The same body sent to a name no session ever had is refused as missing, before the body.
    got = _anonymised(_refusal(lambda: stream(stranger)), name=stranger)
    assert got == ("ResourceNotFoundException", "Session not found: <name>-<account>-<region>"), (
        f"streaming to a never-created session name gave {got!r}"
    )

    sm.stop_training_session(TrainingSessionName=session)
    status = _await_status(sm, session, {"Stopped", "Failed"})
    assert status == "Stopped", f"expected the stopped session to read Stopped, got {status!r}"

    got = _refusal(stream)
    assert got == ("ConflictException", "Session is in Stopped state and cannot accept requests"), (
        f"streaming to the stopped session gave {got!r}"
    )
    kept = runtime.get_sampling_operation_result(
        trainingSessionName=session, operationId=operation_id
    )
    assert kept["status"] == "Completed" and kept["operationResult"] == result["operationResult"], (
        f"the finished sample read differently once the session stopped: status {kept['status']!r}"
    )

    sm.delete_training_session(TrainingSessionName=session)
    gone = _anonymised(_await_gone(sm, session), name=session)
    assert gone == ("ResourceNotFound", "Training session not found: <name>"), (
        f"DescribeTrainingSession on the deleted session gave {gone!r}"
    )

    got = _anonymised(_refusal(stream), name=session)
    assert got == ("ResourceNotFoundException", "Session not found: <name>-<account>-<region>"), (
        f"streaming to the deleted session gave {got!r}"
    )
    got = _anonymised(
        _refusal(
            lambda: runtime.get_sampling_operation_result(
                trainingSessionName=session, operationId=operation_id
            )
        ),
        operation=operation_id,
    )
    assert got == ("ResourceNotFoundException", "Sample request not found: <operation>"), (
        f"reading the sample of the deleted session gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

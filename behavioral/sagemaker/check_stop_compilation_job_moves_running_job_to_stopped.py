"""stop-compilation-job-moves-running-job-to-stopped."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-compilation-job-moves-running-job-to-stopped"
GROUP = "compilation"
SERVICES = ["sagemaker"]

_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _field(num: int, payload) -> bytes:
    """One protobuf field: an int is a varint, bytes or str are length-delimited."""
    if isinstance(payload, int):
        return _varint(num << 3) + _varint(payload)
    data = payload.encode() if isinstance(payload, str) else payload
    return _varint((num << 3) | 2) + _varint(len(data)) + data


def _tensor_info(name: str, width: int) -> bytes:
    dims = _field(1, _field(1, 1)) + _field(1, _field(1, width))
    tensor = _field(1, 1) + _field(2, dims)  # elem_type FLOAT, shape [1, width]
    return _field(1, name) + _field(2, _field(1, tensor))


def _onnx_relu_model() -> bytes:
    """A one-node ONNX graph (Relu over a float [1, 4] tensor), IR 7, opset 12."""
    node = _field(1, "input") + _field(2, "output") + _field(3, "relu") + _field(4, "Relu")
    graph = (
        _field(1, node) + _field(2, "relu-graph")
        + _field(11, _tensor_info("input", 4)) + _field(12, _tensor_info("output", 4))
    )
    return _field(1, 7) + _field(2, "check") + _field(7, graph) + _field(8, _field(2, 12))


def _model_archive() -> bytes:
    body = _onnx_relu_model()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("model.onnx")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _create_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-neo-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _create_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-neo-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents", "cloudwatch:PutMetricData"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="compile-access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="compile-access"), "NoSuchEntity"))
    return arn


def _create_job(sm, kwargs: dict) -> dict:
    """CreateCompilationJob, retried while a just-created role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return sm.create_compilation_job(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower() \
                    or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _poll_terminal(ctx, sm, name: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(30.0, min(600.0, left - 30.0)))
    while True:
        desc = sm.describe_compilation_job(CompilationJobName=name)
        if desc["CompilationJobStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"compilation job still {desc['CompilationJobStatus']!r} when the wait ran out"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StopCompilationJob on a running job returns success and the job ends STOPPED, not COMPLETED,
    while its configuration stays as created and the stopped-status listing names it.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_StopCompilationJob.html
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _create_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="input/model.tar.gz", Body=_model_archive())
    role_arn = _create_role(ctx, iam, bucket)

    name = ctx.unique_name("sim2real-neo-stop-")
    input_uri = f"s3://{bucket}/input/model.tar.gz"
    created = _create_job(sm, {
        "CompilationJobName": name,
        "RoleArn": role_arn,
        "InputConfig": {"S3Uri": input_uri, "DataInputConfig": '{"input": [1, 4]}',
                        "Framework": "ONNX"},
        "OutputConfig": {"S3OutputLocation": f"s3://{bucket}/output/", "TargetDevice": "ml_c5"},
        "StoppingCondition": {"MaxRuntimeInSeconds": 900},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    })
    # Registered before the stop so a failed assert still waits the job out before deleting it.
    ctx.on_cleanup(_teardown(lambda: (_poll_terminal(ctx, sm, name),
                                      sm.delete_compilation_job(CompilationJobName=name)),
                             "ResourceNotFound"))
    arn = created["CompilationJobArn"]
    want_arn = rf"^arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:compilation-job/{name}$"
    assert re.match(want_arn, arn), f"CreateCompilationJob returned an ARN of unexpected shape: {arn!r}"

    stopped = sm.stop_compilation_job(CompilationJobName=name)
    extra = {k: v for k, v in stopped.items() if k != "ResponseMetadata"}
    assert extra == {}, f"StopCompilationJob returned members beyond its empty output: {extra!r}"

    desc = _poll_terminal(ctx, sm, name)
    assert desc["CompilationJobStatus"] == "STOPPED", (
        f"a stopped compilation job ended {desc['CompilationJobStatus']!r}, expected 'STOPPED'"
    )
    assert desc["CompilationJobArn"] == arn, f"Describe ARN {desc['CompilationJobArn']!r} != created ARN"
    assert desc["InputConfig"]["S3Uri"] == input_uri, f"input S3Uri echoed {desc['InputConfig']!r}"
    assert desc["InputConfig"]["Framework"] == "ONNX", f"Framework echoed {desc['InputConfig']!r}"
    assert desc["OutputConfig"]["TargetDevice"] == "ml_c5", f"TargetDevice echoed {desc['OutputConfig']!r}"

    listed = [
        s for page in sm.get_paginator("list_compilation_jobs").paginate(
            NameContains=name, StatusEquals="STOPPED")
        for s in page["CompilationJobSummaries"] if s["CompilationJobName"] == name
    ]
    assert len(listed) == 1, f"STOPPED listing held {len(listed)} entries for the job: {listed!r}"
    assert listed[0]["CompilationJobStatus"] == "STOPPED", f"listing summary: {listed[0]!r}"
    assert listed[0]["CompilationJobArn"] == arn, (
        f"listing ARN {listed[0]['CompilationJobArn']!r} != created {arn!r}"
    )

    others = [
        s for page in sm.get_paginator("list_compilation_jobs").paginate(
            NameContains=name, StatusEquals="COMPLETED")
        for s in page["CompilationJobSummaries"] if s["CompilationJobName"] == name
    ]
    assert others == [], f"the stopped job also appears under COMPLETED: {others!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

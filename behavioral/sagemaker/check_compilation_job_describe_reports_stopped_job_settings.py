"""compilation-job-describe-reports-stopped-job-settings."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compilation-job-describe-reports-stopped-job-settings"
GROUP = "compilation"
SERVICES = ["sagemaker"]

_STOP_TIMEOUT_S = 600.0
_TERMINAL = ("COMPLETED", "FAILED", "STOPPED")
_ARN = r"^arn:aws[a-z-]*:sagemaker:{region}:{account}:compilation-job/{name}$"


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        low = n & 0x7F
        n >>= 7
        if n:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def _num(field: int, value: int) -> bytes:
    return _varint(field << 3) + _varint(value)


def _blob(field: int, payload: bytes | str) -> bytes:
    data = payload.encode() if isinstance(payload, str) else payload
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def _tensor_info(name: str, dims: list[int]) -> bytes:
    shape = b"".join(_blob(1, _num(1, d)) for d in dims)
    tensor = _num(1, 1) + _blob(2, shape)  # elem_type 1 is FLOAT
    return _blob(1, name) + _blob(2, _blob(1, tensor))


def _relu_onnx() -> bytes:
    """A one-node ONNX graph y = Relu(x) over a float tensor of shape [1, 4]."""
    node = _blob(1, "x") + _blob(2, "y") + _blob(3, "act") + _blob(4, "Relu")
    graph = (
        _blob(1, node) + _blob(2, "rectifier")
        + _blob(11, _tensor_info("x", [1, 4])) + _blob(12, _tensor_info("y", [1, 4]))
    )
    opset = _blob(1, "") + _num(2, 11)
    return _num(1, 6) + _blob(2, "handwritten") + _blob(7, graph) + _blob(8, opset)


def _tar_gz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 30.0))


def _poll(read, done, timeout_s: float, interval_s: float = 2.0):
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {timeout_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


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
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _job_gone(sm, name: str) -> bool:
    try:
        sm.describe_compilation_job(CompilationJobName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationException" and err["Message"] == (
            f"No Compilation Job with name {name} found"
        ):
            return True
        raise
    return False


def _retire_job(sm, name: str, timeout_s: float) -> None:
    """Stop the job if it still runs, wait for a terminal status, then delete it."""
    if _job_gone(sm, name):
        return
    status = sm.describe_compilation_job(CompilationJobName=name)["CompilationJobStatus"]
    if status not in _TERMINAL and status != "STOPPING":
        sm.stop_compilation_job(CompilationJobName=name)
    _poll(
        lambda: sm.describe_compilation_job(CompilationJobName=name)["CompilationJobStatus"],
        lambda s: s in _TERMINAL, timeout_s, 5.0,
    )
    sm.delete_compilation_job(CompilationJobName=name)


def _own_role(ctx, iam, sts, bucket: str, job: str) -> str:
    """A role SageMaker assumes with read on the input key and write under the output prefix."""
    role = ctx.unique_name("sim2real-neo-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    assert re.match(rf"^arn:aws[a-z-]*:iam::{ctx.account}:role/{role}$", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/CompilationJobs"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/input/*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/output/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": f"{group}:*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{group}:log-stream:{job}*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="compile", PolicyDocument=json.dumps(policy))
    # IAM exposes no propagation status: assuming the role from this account shows its trust
    # policy has reached STS before SageMaker is asked to assume it.
    for attempt in range(10):
        try:
            sts.assume_role(RoleArn=arn, RoleSessionName="propagation", DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    time.sleep(10)  # fixed-wait: the inline policy has no readable propagation state
    return arn


def _delete_log_streams(logs, job: str) -> None:
    group = "/aws/sagemaker/CompilationJobs"
    try:
        streams = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=job)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for stream in streams["logStreams"]:
        logs.delete_log_stream(logGroupName=group, logStreamName=stream["logStreamName"])



def _start_job(ctx, sm, s3, iam, sts, logs) -> dict:
    """Bucket, ONNX model, role and a started compilation job, each with its cleanup."""
    bucket = ctx.unique_name("sim2real-neo-")
    job = ctx.unique_name("sim2real-neo-job-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(
        Bucket=bucket, Key="input/model.tar.gz", Body=_tar_gz({"model.onnx": _relu_onnx()})
    )
    role_arn = _own_role(ctx, iam, sts, bucket, job)
    ctx.on_cleanup(lambda: _delete_log_streams(logs, job))
    request = {
        "CompilationJobName": job,
        "RoleArn": role_arn,
        "InputConfig": {
            "S3Uri": f"s3://{bucket}/input/model.tar.gz",
            "DataInputConfig": json.dumps({"x": [1, 4]}),
            "Framework": "ONNX",
        },
        "OutputConfig": {"S3OutputLocation": f"s3://{bucket}/output/", "TargetDevice": "ml_c5"},
        "StoppingCondition": {"MaxRuntimeInSeconds": 900},
    }
    resp = sm.create_compilation_job(**request, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _retire_job(sm, job, _budget_s(ctx, 300.0)))
    arn = resp["CompilationJobArn"]
    assert re.match(_ARN.format(region=ctx.region, account=ctx.account, name=job), arn), (
        f"CreateCompilationJob returned an ARN of unexpected shape: {arn!r}"
    )
    return {"job": job, "arn": arn, "request": request}


def _stop_and_wait(ctx, sm, job: str) -> dict:
    sm.stop_compilation_job(CompilationJobName=job)
    return _poll(
        lambda: sm.describe_compilation_job(CompilationJobName=job),
        lambda d: d["CompilationJobStatus"] in _TERMINAL,
        _budget_s(ctx, _STOP_TIMEOUT_S), 3.0,
    )


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeCompilationJob on a job stopped by its owner reports STOPPED with the name, ARN,
    role, input, output and stopping settings it was created with, and a CreationTime no later
    than its LastModifiedTime.
    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DescribeCompilationJob.html
    """
    sm = ctx.client("sagemaker")
    started = _start_job(
        ctx, sm, ctx.client("s3"), ctx.client("iam"), ctx.client("sts"), ctx.client("logs")
    )
    job, req = started["job"], started["request"]

    final = _stop_and_wait(ctx, sm, job)
    assert final["CompilationJobStatus"] == "STOPPED", (
        f"a stopped job ended {final['CompilationJobStatus']!r}: {final.get('FailureReason')!r}"
    )
    desc = sm.describe_compilation_job(CompilationJobName=job)
    assert desc["CompilationJobName"] == job, (
        f"CompilationJobName read back as {desc['CompilationJobName']!r}"
    )
    assert desc["CompilationJobArn"] == started["arn"], (
        "DescribeCompilationJob reported a different ARN than CreateCompilationJob returned"
    )
    assert desc["CompilationJobStatus"] == "STOPPED", (
        f"a second read reported {desc['CompilationJobStatus']!r}, not the terminal STOPPED"
    )
    assert desc["RoleArn"] == req["RoleArn"], "RoleArn read back differs from the role passed"
    got_in = {k: desc["InputConfig"].get(k) for k in req["InputConfig"]}
    assert got_in == req["InputConfig"], f"InputConfig read back as {desc['InputConfig']!r}"
    got_out = {k: desc["OutputConfig"].get(k) for k in req["OutputConfig"]}
    assert got_out == req["OutputConfig"], f"OutputConfig read back as {desc['OutputConfig']!r}"
    assert desc["StoppingCondition"]["MaxRuntimeInSeconds"] == 900, (
        f"StoppingCondition read back as {desc['StoppingCondition']!r}"
    )
    assert desc["CreationTime"] <= desc["LastModifiedTime"], (
        f"CreationTime {desc['CreationTime']!r} is after LastModifiedTime {desc['LastModifiedTime']!r}"
    )
    tagged = sm.list_tags(ResourceArn=started["arn"])["Tags"]
    assert {"Key": "sim2real", "Value": CHECK} in tagged, f"ListTags on the job returned {tagged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

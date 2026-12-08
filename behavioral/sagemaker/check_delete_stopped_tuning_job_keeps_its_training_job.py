"""delete-stopped-tuning-job-keeps-its-training-job."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-stopped-tuning-job-keeps-its-training-job"
GROUP = "tuning"
SERVICES = ["sagemaker"]

# Ceiling on the waits for the tuning job to launch, stop and delete; each is also held
# under the runner's remaining time.
_JOB_BUDGET_S = 1200.0

_TUNING_ARN = re.compile(
    r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:hyper-parameter-tuning-job/(.+)$"
)
_TRAINING_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:training-job/(.+)$")
_TERMINAL = {"Completed", "Failed", "Stopped"}

_SCRIPT = b"print('objective: 0.25')\n"


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _left(ctx, cap: float, floor: float) -> float:
    left = ctx.time_left()
    return min(cap, max(floor, left - 60.0)) if left is not None else cap


def _until(ctx, read, done, what: str, cap: float = _JOB_BUDGET_S, floor: float = 30.0):
    """Poll ``read`` until ``done(result)``; raise naming ``what`` and the last result."""
    wait_budget_s = _left(ctx, cap, floor)
    end = time.monotonic() + wait_budget_s
    delay = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {wait_budget_s:.0f}s; last {got!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded, answering {got!r}")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-hpodel-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _source_tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("train.py")
        info.size = len(_SCRIPT)
        tar.addfile(info, io.BytesIO(_SCRIPT))
    return buf.getvalue()


def _role(ctx, iam, partition: str, bucket: str) -> str:
    name = ctx.unique_name("sim2real-hpodel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:{partition}:s3:::{bucket}",
                    f"arn:{partition}:s3:::{bucket}/*",
                ],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchCheckLayerAvailability",
                    "cloudwatch:PutMetricData",
                ],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "logs:DescribeLogStreams",
                ],
                "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="training", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="training"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _create_tuning_job(sm, **request) -> dict:
    """CreateHyperParameterTuningJob, retried while a new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return sm.create_hyper_parameter_tuning_job(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _children(sm, tuning: str) -> list[str]:
    pages = sm.get_paginator("list_training_jobs_for_hyper_parameter_tuning_job").paginate(
        HyperParameterTuningJobName=tuning
    )
    return [j["TrainingJobName"] for p in pages for j in p["TrainingJobSummaries"]]


def _tuning_status(sm, tuning: str) -> str | None:
    try:
        return sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning)[
            "HyperParameterTuningJobStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _training_job(sm, job: str) -> dict | None:
    """DescribeTrainingJob, or None once the job is gone."""
    try:
        return sm.describe_training_job(TrainingJobName=job)
    except ClientError as exc:
        err = exc.response["Error"]
        # A deleted training job reads back as this validation error, not ResourceNotFound.
        if (err["Code"], err["Message"]) == ("ValidationException", "Requested resource not found."):
            return None
        if err["Code"] == "ResourceNotFound":
            return None
        raise


def _training_status(sm, job: str) -> str | None:
    d = _training_job(sm, job)
    return None if d is None else d["TrainingJobStatus"]


def _drop_log_streams(logs, job: str) -> None:
    try:
        streams = logs.describe_log_streams(
            logGroupName="/aws/sagemaker/TrainingJobs", logStreamNamePrefix=f"{job}/"
        )["logStreams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for stream in streams:
        try:
            logs.delete_log_stream(
                logGroupName="/aws/sagemaker/TrainingJobs", logStreamName=stream["logStreamName"]
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _drop_recorded_trials(sm, component: str) -> None:
    """Unlink the trial component SageMaker records for a training job and delete its trials."""
    pages = sm.get_paginator("list_trials").paginate(TrialComponentName=component)
    trials = [t["TrialName"] for p in pages for t in p["TrialSummaries"]]
    for trial in trials:
        _gone_ok(
            lambda t=trial: sm.disassociate_trial_component(
                TrialComponentName=component, TrialName=t
            ),
            "ResourceNotFound",
        )()
        _gone_ok(lambda t=trial: sm.delete_trial(TrialName=t), "ResourceNotFound")()


def _reap_trial_component(sm, name: str, reads: int = 3, interval_s: float = 2.0) -> None:
    """Delete the trial component SageMaker records for a training job, which can appear after
    the job is gone, until ``reads`` consecutive reads find it absent."""
    end = time.monotonic() + 240.0
    absent = 0
    while absent < reads:
        try:
            sm.describe_trial_component(TrialComponentName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise
            absent += 1
        else:
            absent = 0
            _gone_ok(lambda: sm.delete_trial_component(TrialComponentName=name), "ResourceNotFound")()
        if absent < reads:
            if time.monotonic() > end:
                raise AssertionError(f"trial component {name} kept reappearing for 240s")
            time.sleep(interval_s)


def _warm_pool(sm, job: str) -> str | None:
    d = _training_job(sm, job)
    return None if d is None else d.get("WarmPoolStatus", {}).get("Status")


def _retire_training_job(ctx, sm, logs, job: str) -> None:
    """Stop the training job if it runs, wait for it to end, delete it and what it recorded."""
    if _training_status(sm, job) == "InProgress":
        _gone_ok(lambda: sm.stop_training_job(TrainingJobName=job), "ResourceNotFound")()
    _until(
        ctx,
        lambda: _training_status(sm, job),
        lambda s: s is None or s in _TERMINAL,
        f"training job {job} ending",
    )
    # A tuning job's training jobs keep a warm pool that cannot be released by hand, and a job
    # holding an Available pool is not deletable, so wait for the pool to expire.
    _until(
        ctx,
        lambda: _warm_pool(sm, job),
        lambda w: w != "Available",
        "warm pool expiry",
        cap=900.0,
        floor=600.0,
    )
    _gone_ok(lambda: sm.delete_training_job(TrainingJobName=job), "ResourceNotFound")()
    _until(ctx, lambda: _training_status(sm, job), lambda s: s is None, "training job deletion")
    _drop_recorded_trials(sm, f"{job}-aws-training-job")
    _reap_trial_component(sm, f"{job}-aws-training-job")
    _drop_log_streams(logs, job)


def _retire(ctx, sm, logs, tuning: str) -> None:
    """Stop the tuning job, wait for it to end, then delete it and every training job it ran."""
    if _tuning_status(sm, tuning) is None:
        return
    if _tuning_status(sm, tuning) == "InProgress":
        sm.stop_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning)
    _until(ctx, lambda: _tuning_status(sm, tuning), lambda s: s in _TERMINAL, "tuning stop")
    jobs = _children(sm, tuning)
    _gone_ok(
        lambda: sm.delete_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning),
        "ResourceNotFound",
    )()
    _until(ctx, lambda: _tuning_status(sm, tuning), lambda s: s is None, "tuning deletion")
    for job in jobs:
        _retire_training_job(ctx, sm, logs, job)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteHyperParameterTuningJob removes a stopped tuning job from Describe and List, while the
    training job it launched stays readable and still names the deleted job's ARN.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_DeleteHyperParameterTuningJob.html
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="data/train.csv", Body=b"1,0.5\n0,0.25\n1,0.75\n")
    s3.put_object(Bucket=bucket, Key="code/sourcedir.tar.gz", Body=_source_tarball())
    role_arn = _role(ctx, iam, partition, bucket)

    tuning = ctx.unique_name("sim2real-hpd-")
    created = _create_tuning_job(
        sm,
        HyperParameterTuningJobName=tuning,
        HyperParameterTuningJobConfig={
            "Strategy": "Random",
            "HyperParameterTuningJobObjective": {"Type": "Minimize", "MetricName": "objective"},
            "ResourceLimits": {"MaxNumberOfTrainingJobs": 1, "MaxParallelTrainingJobs": 1},
            "ParameterRanges": {
                "ContinuousParameterRanges": [
                    {"Name": "lr", "MinValue": "0.01", "MaxValue": "0.1", "ScalingType": "Auto"}
                ]
            },
        },
        TrainingJobDefinition={
            "StaticHyperParameters": {
                "sagemaker_program": "train.py",
                "sagemaker_submit_directory": f"s3://{bucket}/code/sourcedir.tar.gz",
            },
            "AlgorithmSpecification": {
                "TrainingImage": (
                    f"763104351884.dkr.ecr.{ctx.region}.amazonaws.com/"
                    "pytorch-training:2.0.0-cpu-py310"
                ),
                "TrainingInputMode": "File",
                "MetricDefinitions": [{"Name": "objective", "Regex": "objective: ([0-9.]+)"}],
            },
            "RoleArn": role_arn,
            "InputDataConfig": [
                {
                    "ChannelName": "train",
                    "ContentType": "text/csv",
                    "DataSource": {
                        "S3DataSource": {
                            "S3DataType": "S3Prefix",
                            "S3Uri": f"s3://{bucket}/data/",
                            "S3DataDistributionType": "FullyReplicated",
                        }
                    },
                }
            ],
            "OutputDataConfig": {"S3OutputPath": f"s3://{bucket}/output/"},
            "ResourceConfig": {"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
            "StoppingCondition": {"MaxRuntimeInSeconds": 600},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _retire(ctx, sm, logs, tuning))
    # SageMaker records the tuning job as an experiment of its own; it outlives the job.
    ctx.on_cleanup(
        _gone_ok(
            lambda: sm.delete_experiment(ExperimentName=f"{tuning}-aws-tuning-job"),
            "ResourceNotFound",
        )
    )
    tuning_arn = created["HyperParameterTuningJobArn"]
    m = _TUNING_ARN.match(tuning_arn)
    assert m and m.group(1) == tuning, f"the tuning job ARN has an unexpected shape: {tuning_arn!r}"

    children = _until(ctx, lambda: _children(sm, tuning), bool, "the first training job launching")
    assert len(children) == 1, f"a one-job tuning budget launched {children!r}"
    child = children[0]
    ctx.on_cleanup(lambda: _retire_training_job(ctx, sm, logs, child))
    sm.stop_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning)

    stopped = _until(
        ctx,
        lambda: sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning),
        lambda d: d["HyperParameterTuningJobStatus"] in _TERMINAL,
        "the tuning job stopping",
    )
    assert stopped["HyperParameterTuningJobStatus"] == "Stopped", (
        f"the stopped tuning job ended {stopped['HyperParameterTuningJobStatus']!r}"
    )
    assert stopped["HyperParameterTuningJobArn"] == tuning_arn, (
        f"DescribeHyperParameterTuningJob ARN is {stopped['HyperParameterTuningJobArn']!r}"
    )
    child_end = _until(
        ctx,
        lambda: _training_status(sm, child),
        lambda s: s in _TERMINAL,
        "the training job ending",
    )

    sm.delete_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning)
    _until(
        ctx,
        lambda: _tuning_status(sm, tuning),
        lambda s: s is None,
        "the deleted tuning job becoming unreadable",
    )
    gone = _refusal(
        lambda: sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=tuning)
    )
    want = (
        "ResourceNotFound",
        f"Amazon SageMaker can't find a tuning job called {tuning}. Type another name.",
    )
    assert gone == want, f"reading the deleted tuning job gave {gone!r}, expected {want!r}"

    listed = [
        j["HyperParameterTuningJobName"]
        for p in sm.get_paginator("list_hyper_parameter_tuning_jobs").paginate(NameContains=tuning)
        for j in p["HyperParameterTuningJobSummaries"]
    ]
    assert tuning not in listed, f"ListHyperParameterTuningJobs still lists the deleted job: {listed!r}"

    kept = sm.describe_training_job(TrainingJobName=child)
    assert _TRAINING_ARN.match(kept["TrainingJobArn"]), (
        f"the surviving training job ARN has an unexpected shape: {kept['TrainingJobArn']!r}"
    )
    assert kept["TrainingJobStatus"] == child_end, (
        f"the training job moved from {child_end!r} to {kept['TrainingJobStatus']!r} on deletion"
    )
    assert kept.get("TuningJobArn") == tuning_arn, (
        f"the surviving training job names tuning job {kept.get('TuningJobArn')!r}, not the deleted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

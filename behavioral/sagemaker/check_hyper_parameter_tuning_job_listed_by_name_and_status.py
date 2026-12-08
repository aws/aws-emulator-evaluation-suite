"""hyper-parameter-tuning-job-listed-by-name-and-status."""
from __future__ import annotations

import json
import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hyper-parameter-tuning-job-listed-by-name-and-status"
GROUP = "tuning-lifecycle"
SERVICES = ["sagemaker"]

#: Registry account serving the SageMaker built-in XGBoost algorithm image in each Region.
_XGBOOST_REGISTRY = {
    "ap-northeast-1": "354813040037",
    "ap-northeast-2": "366743142698",
    "ap-south-1": "720646828776",
    "ap-southeast-1": "121021644041",
    "ap-southeast-2": "783357654285",
    "ca-central-1": "341280168497",
    "eu-central-1": "492215442770",
    "eu-north-1": "662702820516",
    "eu-west-1": "141502667606",
    "eu-west-2": "764974769150",
    "eu-west-3": "659782779980",
    "sa-east-1": "737474898029",
    "us-east-1": "683313688378",
    "us-east-2": "257758044811",
    "us-west-1": "746614075791",
    "us-west-2": "246618743249",
}
_TUNING_BUDGET_S = 1500
_GONE_WAIT_S = 300
_ROLE_RETRY_WAIT_S = 120


def _gone_ok(undo, *codes: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _bounded(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else min(wanted_s, max(15.0, left - 60))


def _csv(rows: int, seed: int) -> bytes:
    """Label-first rows of two features, separable by their sum, for binary:logistic."""
    rng = random.Random(seed)
    lines = []
    for _ in range(rows):
        a, b = rng.uniform(0, 1), rng.uniform(0, 1)
        lines.append(f"{1 if a + b > 1 else 0},{a:.4f},{b:.4f}")
    return ("\n".join(lines) + "\n").encode()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _drop_training_streams(logs, job: str) -> None:
    group = "/aws/sagemaker/TrainingJobs"
    try:
        pages = logs.get_paginator("describe_log_streams").paginate(
            logGroupName=group, logStreamNamePrefix=job
        )
        names = [s["logStreamName"] for p in pages for s in p["logStreams"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for name in names:
        _gone_ok(
            lambda n=name: logs.delete_log_stream(logGroupName=group, logStreamName=n),
            "ResourceNotFoundException",
        )()


def _stop_then_delete(ctx, sm, job: str) -> None:
    """Stop the job if it is still running, wait for a terminal state, then delete it."""
    try:
        status = sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=job)[
            "HyperParameterTuningJobStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    if status == "InProgress":
        sm.stop_hyper_parameter_tuning_job(HyperParameterTuningJobName=job)
    stop_at = time.monotonic() + _bounded(ctx, _GONE_WAIT_S)
    while status in ("InProgress", "Stopping"):
        if time.monotonic() > stop_at:
            raise AssertionError(f"tuning job still {status!r} at cleanup")
        time.sleep(2)
        status = sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=job)[
            "HyperParameterTuningJobStatus"
        ]
    if status != "Deleting":
        sm.delete_hyper_parameter_tuning_job(HyperParameterTuningJobName=job)


def _drop_tuning_experiment(sm, job: str) -> None:
    """Delete the experiment a tuning job records, with its trials and their trial components."""
    experiment = f"{job}-aws-tuning-job"
    try:
        trials = [
            t["TrialName"]
            for p in sm.get_paginator("list_trials").paginate(ExperimentName=experiment)
            for t in p["TrialSummaries"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return
        raise
    for trial in trials:
        components = [
            c["TrialComponentName"]
            for p in sm.get_paginator("list_trial_components").paginate(TrialName=trial)
            for c in p["TrialComponentSummaries"]
        ]
        for component in components:
            sm.disassociate_trial_component(TrialComponentName=component, TrialName=trial)
            _gone_ok(
                lambda c=component: sm.delete_trial_component(TrialComponentName=c),
                "ResourceNotFound",
            )()
        _gone_ok(lambda t=trial: sm.delete_trial(TrialName=t), "ResourceNotFound")()
    _gone_ok(lambda: sm.delete_experiment(ExperimentName=experiment), "ResourceNotFound")()


def _listed(sm, **filters) -> list[dict]:
    found = []
    for page in sm.get_paginator("list_hyper_parameter_tuning_jobs").paginate(**filters):
        found.extend(page["HyperParameterTuningJobSummaries"])
    return found


def _create_tuning_job(ctx, sm, job: str, spec: dict) -> dict:
    """Create the job, retrying only while the new role is not yet assumable."""
    stop_at = time.monotonic() + _bounded(ctx, _ROLE_RETRY_WAIT_S)
    for attempt in range(10):
        try:
            return sm.create_hyper_parameter_tuning_job(HyperParameterTuningJobName=job, **spec)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and "assume" in err.get("Message", "")
            if not propagating or attempt == 9 or time.monotonic() > stop_at:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tuning job run to completion is listed by a name filter and by its terminal status with
    its strategy, limits and child-job counts, is filtered out by another status, and once deleted
    leaves the listing while describe and stop on its name are refused as not found.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    registry = _XGBOOST_REGISTRY.get(ctx.region)
    assert registry, f"no built-in XGBoost image registry known for Region {ctx.region!r}"
    image = f"{registry}.dkr.ecr.{ctx.region}.amazonaws.com/sagemaker-xgboost:1.7-1"

    bucket = ctx.unique_name("sim2real-behav-hpo-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone_ok(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="train/data.csv", Body=_csv(120, 7))
    s3.put_object(Bucket=bucket, Key="validation/data.csv", Body=_csv(40, 11))

    role = ctx.unique_name("sim2real-behav-hpo-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams", "cloudwatch:PutMetricData",
                        "ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                        "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="tuning-access", PolicyDocument=json.dumps(access))

    job = ctx.unique_name("sim2real-hpo-")
    spec = {
        "HyperParameterTuningJobConfig": {
            "Strategy": "Random",
            "HyperParameterTuningJobObjective": {"Type": "Minimize", "MetricName": "validation:logloss"},
            "ResourceLimits": {"MaxNumberOfTrainingJobs": 1, "MaxParallelTrainingJobs": 1},
            "ParameterRanges": {
                "ContinuousParameterRanges": [
                    {"Name": "eta", "MinValue": "0.1", "MaxValue": "0.5", "ScalingType": "Linear"}
                ]
            },
        },
        "TrainingJobDefinition": {
            "StaticHyperParameters": {"objective": "binary:logistic", "num_round": "5"},
            "AlgorithmSpecification": {"TrainingImage": image, "TrainingInputMode": "File"},
            "RoleArn": role_arn,
            "InputDataConfig": [
                {"ChannelName": channel, "ContentType": "text/csv",
                 "DataSource": {"S3DataSource": {"S3DataType": "S3Prefix",
                                                 "S3Uri": f"s3://{bucket}/{channel}/",
                                                 "S3DataDistributionType": "FullyReplicated"}}}
                for channel in ("train", "validation")
            ],
            "OutputDataConfig": {"S3OutputPath": f"s3://{bucket}/output/"},
            "ResourceConfig": {"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
            "StoppingCondition": {"MaxRuntimeInSeconds": 900},
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    ctx.on_cleanup(lambda: _drop_training_streams(logs, job))
    made = _create_tuning_job(ctx, sm, job, spec)
    ctx.on_cleanup(lambda: _drop_tuning_experiment(sm, job))
    ctx.on_cleanup(lambda: _stop_then_delete(ctx, sm, job))
    job_arn = made["HyperParameterTuningJobArn"]
    assert job_arn == f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:hyper-parameter-tuning-job/{job}", (
        f"tuning job ARN has an unexpected form: {job_arn!r}"
    )

    limit = _bounded(ctx, _TUNING_BUDGET_S)
    stop_at = time.monotonic() + limit
    while True:
        described = sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=job)
        status = described["HyperParameterTuningJobStatus"]
        if status not in ("InProgress", "Stopping"):
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"tuning job still {status!r} after {limit:.0f}s")
        time.sleep(2)
    assert status == "Completed", (
        f"tuning job ended {status!r}: {described.get('FailureReason')!r}"
    )

    by_name = _listed(sm, NameContains=job)
    assert [s["HyperParameterTuningJobName"] for s in by_name] == [job], (
        f"name filter listed {[s['HyperParameterTuningJobName'] for s in by_name]!r}"
    )
    summary = by_name[0]
    assert summary["HyperParameterTuningJobArn"] == job_arn, (
        f"listed ARN differs from the created one: {summary['HyperParameterTuningJobArn']!r}"
    )
    assert summary["HyperParameterTuningJobStatus"] == "Completed", (
        f"listed status {summary['HyperParameterTuningJobStatus']!r}, described 'Completed'"
    )
    assert summary["Strategy"] == "Random", f"listed strategy {summary['Strategy']!r}"
    assert summary["ResourceLimits"]["MaxNumberOfTrainingJobs"] == 1, (
        f"listed limits {summary['ResourceLimits']!r}"
    )
    assert summary["ResourceLimits"]["MaxParallelTrainingJobs"] == 1, (
        f"listed limits {summary['ResourceLimits']!r}"
    )
    counters = summary["TrainingJobStatusCounters"]
    assert counters["Completed"] == 1 and counters["Stopped"] == 0, (
        f"listed child-job counters {counters!r}"
    )
    assert summary["CreationTime"] == described["CreationTime"], (
        f"listed creation time {summary['CreationTime']!r} differs from {described['CreationTime']!r}"
    )

    completed = [s["HyperParameterTuningJobName"] for s in _listed(sm, NameContains=job, StatusEquals="Completed")]
    assert completed == [job], f"Completed filter listed {completed!r}"
    stopped = [s["HyperParameterTuningJobName"] for s in _listed(sm, NameContains=job, StatusEquals="Stopped")]
    assert stopped == [], f"Stopped filter listed a completed job: {stopped!r}"

    sm.delete_hyper_parameter_tuning_job(HyperParameterTuningJobName=job)
    limit = _bounded(ctx, _GONE_WAIT_S)
    stop_at = time.monotonic() + limit
    remaining = _listed(sm, NameContains=job)
    while remaining:
        if time.monotonic() > stop_at:
            raise AssertionError(
                f"deleted tuning job still listed after {limit:.0f}s: "
                f"{[s['HyperParameterTuningJobStatus'] for s in remaining]!r}"
            )
        time.sleep(2)
        remaining = _listed(sm, NameContains=job)

    missing = f"Amazon SageMaker can't find a tuning job called {job}. Type another name."
    for verb, call in (
        ("describe", sm.describe_hyper_parameter_tuning_job),
        ("stop", sm.stop_hyper_parameter_tuning_job),
    ):
        try:
            call(HyperParameterTuningJobName=job)
        except ClientError as exc:
            err = exc.response["Error"]
            assert (err["Code"], err.get("Message")) == ("ResourceNotFound", missing), (
                f"{verb} of the deleted tuning job answered {err['Code']!r}: {err.get('Message')!r}"
            )
        else:
            raise AssertionError(f"{verb} of the deleted tuning job succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""tuning-job-completes-once-target-objective-is-reached."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tuning-job-completes-once-target-objective-is-reached"
GROUP = "completion-criteria"
SERVICES = ['sagemaker']

_BUDGET_S = 1500
_PREFIX = "sim2real-hpo-tgt-"
_OBJECTIVE = "validation:logloss"
# An untrained model's logloss is about 0.69, so only a trained first job meets this.
_TARGET = 0.5
_MAX_JOBS = 3
# Registry account that serves the built-in XGBoost image in each Region the check may run in.
_XGBOOST_REGISTRY = {
    "us-east-1": "683313688378", "us-east-2": "257758044811", "us-west-1": "746614075791",
    "us-west-2": "246618743249", "eu-west-1": "141502667606", "eu-central-1": "492215442770",
    "ap-northeast-1": "354813040037", "ap-northeast-2": "366743142698",
    "ap-southeast-1": "121021644041", "ap-southeast-2": "783357654285",
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role_propagating(code: str, message: str) -> bool:
    """A new role SageMaker cannot use yet: not assumable, its keys or its inline policy not seen."""
    return code == "ValidationException" and (
        "sts:AssumeRole" in message or message.startswith("Could not assume role")
        or "The AWS Access Key Id you provided does not exist in our records" in message
        or "because no identity-based policy allows the s3:ListBucket action" in message)


def _role_not_ready(exc: ClientError) -> bool:
    err = exc.response["Error"]
    return _role_propagating(err["Code"], err.get("Message", ""))


def _send(fn):
    """Call ``fn``, waiting out only the propagation window of the role the check just made."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if not _role_not_ready(exc) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _left(ctx) -> float:
    left = ctx.time_left()
    return float(_BUDGET_S) if left is None else max(30.0, left - 120.0)


def _csv(seed: int) -> bytes:
    rows = []
    for i in range(80):
        a = ((i * 7 + seed) % 13) / 13.0
        b = ((i * 5 + seed * 3) % 17) / 17.0
        label = 1 if a + b > 1.0 else 0
        rows.append(f"{label},{a:.4f},{b:.4f}")
    return ("\n".join(rows) + "\n").encode()


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name(_PREFIX).lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _make_role(ctx, iam, bucket: str, image_account: str) -> str:
    name = ctx.unique_name(_PREFIX)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:{part}:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject"],
         "Resource": [f"arn:{part}:s3:::{bucket}/train/*", f"arn:{part}:s3:::{bucket}/validation/*"]},
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:{part}:s3:::{bucket}/out/*"},
        {"Effect": "Allow", "Action": ["cloudwatch:PutMetricData", "ecr:GetAuthorizationToken"],
         "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"],
         "Resource": f"arn:{part}:ecr:{ctx.region}:{image_account}:repository/sagemaker-xgboost"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogStreams"],
         "Resource": f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/TrainingJobs*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="training", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="training"),
                             "NoSuchEntity"))
    return arn


def _tuning_status(sm, name: str) -> str | None:
    try:
        return sm.describe_hyper_parameter_tuning_job(
            HyperParameterTuningJobName=name)["HyperParameterTuningJobStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _children(sm, name: str) -> list[dict]:
    pages = sm.get_paginator("list_training_jobs_for_hyper_parameter_tuning_job").paginate(
        HyperParameterTuningJobName=name)
    return [s for page in pages for s in page["TrainingJobSummaries"]]


def _retire_tuning_job(sm, name: str) -> None:
    """Stop the tuning job if it still runs, wait until it and its training jobs end, delete it."""
    status = _tuning_status(sm, name)
    if status is None:
        return
    if status == "InProgress":
        sm.stop_hyper_parameter_tuning_job(HyperParameterTuningJobName=name)
    deadline = time.monotonic() + 900
    delay = 2.0
    while True:
        status = _tuning_status(sm, name)
        if status is None:
            return
        running = [c["TrainingJobName"] for c in _children(sm, name)
                   if c["TrainingJobStatus"] in ("InProgress", "Stopping")]
        if status not in ("InProgress", "Stopping") and not running:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"tuning job still {status} with {len(running)} running training jobs")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    _teardown(lambda: sm.delete_hyper_parameter_tuning_job(HyperParameterTuningJobName=name),
              "ResourceNotFound")()


def _delete_training_log_streams(logs, prefix: str) -> None:
    """Delete the training log streams named after this check's tuning job."""
    group = "/aws/sagemaker/TrainingJobs"
    try:
        pages = logs.get_paginator("describe_log_streams").paginate(
            logGroupName=group, logStreamNamePrefix=prefix)
        names = [s["logStreamName"] for page in pages for s in page["logStreams"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for stream in names:
        _teardown(lambda s=stream: logs.delete_log_stream(logGroupName=group, logStreamName=s),
                  "ResourceNotFoundException")()


def _wait_terminal(ctx, sm, name: str) -> dict:
    deadline = time.monotonic() + min(float(_BUDGET_S), _left(ctx))
    delay = 2.0
    while True:
        desc = sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=name)
        if desc["HyperParameterTuningJobStatus"] in ("Completed", "Failed", "Stopped"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"tuning job still {desc['HyperParameterTuningJobStatus']!r} when the budget ran out")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _request(name: str, role_arn: str, image: str, bucket: str) -> dict:
    def channel(label: str) -> dict:
        return {"ChannelName": label, "ContentType": "text/csv", "CompressionType": "None",
                "DataSource": {"S3DataSource": {
                    "S3DataType": "S3Prefix", "S3Uri": f"s3://{bucket}/{label}/",
                    "S3DataDistributionType": "FullyReplicated"}}}

    return {
        "HyperParameterTuningJobName": name,
        "HyperParameterTuningJobConfig": {
            "Strategy": "Random",
            "HyperParameterTuningJobObjective": {"Type": "Minimize", "MetricName": _OBJECTIVE},
            "ResourceLimits": {"MaxNumberOfTrainingJobs": _MAX_JOBS, "MaxParallelTrainingJobs": 1},
            "ParameterRanges": {"ContinuousParameterRanges": [
                {"Name": "eta", "MinValue": "0.2", "MaxValue": "0.6", "ScalingType": "Linear"}]},
            "TrainingJobEarlyStoppingType": "Off",
            "TuningJobCompletionCriteria": {"TargetObjectiveMetricValue": _TARGET},
        },
        "TrainingJobDefinition": {
            "StaticHyperParameters": {"objective": "binary:logistic", "num_round": "8", "max_depth": "3"},
            "AlgorithmSpecification": {"TrainingImage": image, "TrainingInputMode": "File"},
            "RoleArn": role_arn,
            "InputDataConfig": [channel("train"), channel("validation")],
            "OutputDataConfig": {"S3OutputPath": f"s3://{bucket}/out/"},
            "ResourceConfig": {"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
            "StoppingCondition": {"MaxRuntimeInSeconds": 900},
            "EnableNetworkIsolation": True,
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A sequential tuning job whose first training job reaches TargetObjectiveMetricValue completes
    with that one job, which is its best job, though its budget allows more.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/automatic-model-tuning-progress.html
    """
    image_account = _XGBOOST_REGISTRY.get(ctx.region)
    assert image_account, f"no built-in XGBoost image registry is listed for Region {ctx.region!r}"
    image = f"{image_account}.dkr.ecr.{ctx.region}.amazonaws.com/sagemaker-xgboost:1.7-1"
    s3, iam, sm = ctx.client("s3"), ctx.client("iam"), ctx.client("sagemaker")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="train/data.csv", Body=_csv(1))
    s3.put_object(Bucket=bucket, Key="validation/data.csv", Body=_csv(4))
    role_arn = _make_role(ctx, iam, bucket, image_account)

    name = ctx.unique_name(_PREFIX)
    ctx.on_cleanup(lambda: _delete_training_log_streams(ctx.client("logs"), name))
    ctx.on_cleanup(lambda: _retire_tuning_job(sm, name))
    _send(lambda: sm.create_hyper_parameter_tuning_job(**_request(name, role_arn, image, bucket)))

    final = _wait_terminal(ctx, sm, name)
    assert final["HyperParameterTuningJobStatus"] == "Completed", (
        f"tuning job ended {final['HyperParameterTuningJobStatus']!r}: {final.get('FailureReason')!r}")
    criteria = final["HyperParameterTuningJobConfig"].get("TuningJobCompletionCriteria", {})
    assert criteria.get("TargetObjectiveMetricValue") == _TARGET, (
        f"completion criteria read back as {criteria!r}")

    kids = _children(sm, name)
    assert len(kids) == 1, (
        f"the tuning job launched {len(kids)} training jobs one at a time; the first reaching the "
        f"target should stop it before any other of its {_MAX_JOBS}")
    first = kids[0]
    reached = first.get("FinalHyperParameterTuningJobObjectiveMetric", {}).get("Value")
    assert first["TrainingJobStatus"] == "Completed" and reached is not None and reached <= _TARGET, (
        f"the first training job ended {first['TrainingJobStatus']!r} with objective {reached!r}; "
        f"the target is {_TARGET!r}")
    best = final["BestTrainingJob"]
    value = best["FinalHyperParameterTuningJobObjectiveMetric"]["Value"]
    assert best["TrainingJobStatus"] == "Completed", f"best training job is {best['TrainingJobStatus']!r}"
    assert value <= _TARGET, f"best objective {value!r} does not meet the target {_TARGET!r}"
    assert best["TrainingJobName"] in {k["TrainingJobName"] for k in kids}, (
        "the best training job is not one the tuning job lists")
    job = sm.describe_training_job(TrainingJobName=best["TrainingJobName"])
    assert job["TrainingJobStatus"] == "Completed" and job["TuningJobArn"] == final["HyperParameterTuningJobArn"], (
        f"best training job reads back {job['TrainingJobStatus']!r} under tuning job "
        f"{'the same' if job.get('TuningJobArn') == final['HyperParameterTuningJobArn'] else 'another'}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

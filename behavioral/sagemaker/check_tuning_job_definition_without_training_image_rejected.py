"""tuning-job-definition-without-training-image-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tuning-job-definition-without-training-image-rejected"
GROUP = "algorithm-specification"
SERVICES = ['sagemaker']

_BUDGET_S = 1500
_PREFIX = "sim2real-hpo-noimg-"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled_refusal(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets once the new role is assumable; an AssumeRole refusal is propagation."""
    for attempt in range(10):
        got = _refusal(fn)
        if not _role_propagating(*got) or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _accepted(fn) -> dict:
    """Result of ``fn`` once the new role is assumable; any other refusal raises."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if not _role_propagating(err["Code"], err.get("Message", "")) or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _role_propagating(code: str, message: str) -> bool:
    """A new role SageMaker cannot assume yet is refused with one of these two wordings."""
    return code == "ValidationException" and (
        "sts:AssumeRole" in message or message.startswith("Could not assume role"))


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


def _drop_log_streams(logs, prefix: str) -> None:
    """Delete every training log stream whose name starts with ``prefix``."""
    group = "/aws/sagemaker/TrainingJobs"
    try:
        streams = [st["logStreamName"]
                   for page in logs.get_paginator("describe_log_streams").paginate(
                       logGroupName=group, logStreamNamePrefix=prefix)
                   for st in page["logStreams"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        streams = []
    for stream in streams:
        _teardown(lambda st=stream: logs.delete_log_stream(logGroupName=group, logStreamName=st),
                  "ResourceNotFoundException")()


def _request(name: str, role_arn: str, image: str | None, bucket: str) -> dict:
    def channel(label: str) -> dict:
        return {"ChannelName": label, "ContentType": "text/csv", "CompressionType": "None",
                "DataSource": {"S3DataSource": {
                    "S3DataType": "S3Prefix", "S3Uri": f"s3://{bucket}/{label}/",
                    "S3DataDistributionType": "FullyReplicated"}}}

    # With no image the specification names neither an image nor an algorithm.
    algorithm = {"TrainingInputMode": "File"}
    if image is not None:
        algorithm["TrainingImage"] = image
    return {
        "HyperParameterTuningJobName": name,
        "HyperParameterTuningJobConfig": {
            "Strategy": "Random",
            "HyperParameterTuningJobObjective": {"Type": "Minimize", "MetricName": "validation:logloss"},
            "ResourceLimits": {"MaxNumberOfTrainingJobs": 1, "MaxParallelTrainingJobs": 1},
            "ParameterRanges": {"ContinuousParameterRanges": [
                {"Name": "eta", "MinValue": "0.2", "MaxValue": "0.6", "ScalingType": "Linear"}]},
        },
        "TrainingJobDefinition": {
            "StaticHyperParameters": {"objective": "binary:logistic", "num_round": "4", "max_depth": "3"},
            "AlgorithmSpecification": algorithm,
            "RoleArn": role_arn,
            "InputDataConfig": [channel("train"), channel("validation")],
            "OutputDataConfig": {"S3OutputPath": f"s3://{bucket}/out/"},
            "ResourceConfig": {"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
            "StoppingCondition": {"MaxRuntimeInSeconds": 900},
            "EnableNetworkIsolation": True,
        },
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tuning job definition whose AlgorithmSpecification names neither TrainingImage nor
    AlgorithmName is refused as ValidationException and leaves no tuning job; the same definition
    with TrainingImage set is accepted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_HyperParameterAlgorithmSpecification.html
    """
    image_account = _XGBOOST_REGISTRY.get(ctx.region)
    assert image_account, f"no built-in XGBoost image registry is listed for Region {ctx.region!r}"
    image = f"{image_account}.dkr.ecr.{ctx.region}.amazonaws.com/sagemaker-xgboost:1.7-1"
    s3, iam, sm = ctx.client("s3"), ctx.client("iam"), ctx.client("sagemaker")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="train/data.csv", Body=_csv(1))
    s3.put_object(Bucket=bucket, Key="validation/data.csv", Body=_csv(4))
    role_arn = _make_role(ctx, iam, bucket, image_account)

    refused = ctx.unique_name(_PREFIX)
    ctx.on_cleanup(lambda: _retire_tuning_job(sm, refused))
    got = _settled_refusal(lambda: sm.create_hyper_parameter_tuning_job(
        **_request(refused, role_arn, None, bucket)))
    expected = ("ValidationException", "TrainingImage can not be null.")
    assert got == expected, f"the request was refused with {got!r}, expected {expected!r}"

    absent = _refusal(lambda: sm.describe_hyper_parameter_tuning_job(
        HyperParameterTuningJobName=refused))
    assert absent == ("ResourceNotFound", f"Amazon SageMaker can't find a tuning job called {refused}. Type another name."), (
        f"the refused tuning job reads back as {absent!r}")
    pages = sm.get_paginator("list_hyper_parameter_tuning_jobs").paginate(NameContains=refused)
    listed = [j["HyperParameterTuningJobName"] for p in pages for j in p["HyperParameterTuningJobSummaries"]]
    assert refused not in listed, "the refused tuning job is listed"

    accepted = ctx.unique_name(_PREFIX)
    ctx.on_cleanup(lambda: _drop_log_streams(ctx.client("logs"), accepted))
    ctx.on_cleanup(lambda: _retire_tuning_job(sm, accepted))
    _accepted(lambda: sm.create_hyper_parameter_tuning_job(
        **_request(accepted, role_arn, image, bucket)))
    desc = sm.describe_hyper_parameter_tuning_job(HyperParameterTuningJobName=accepted)
    named = desc["TrainingJobDefinition"]["AlgorithmSpecification"].get("TrainingImage")
    assert named == image, f"the accepted tuning job reads back TrainingImage {named!r}, expected {image!r}"
    assert desc["HyperParameterTuningJobStatus"] in ("InProgress", "Completed"), (
        f"the accepted tuning job is {desc['HyperParameterTuningJobStatus']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""tuning-objective-unknown-to-builtin-algorithm-rejected."""
from __future__ import annotations

import datetime
import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tuning-objective-unknown-to-builtin-algorithm-rejected"
GROUP = "objective-metric"
SERVICES = ["cloudwatch", "sagemaker"]

_BUDGET_S = 1500
_PREFIX = "sim2real-xsvc-cw-"
_OBJECTIVE = "validation:logloss"
_UNKNOWN_OBJECTIVE = "validation:never-emitted"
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


def _request(name: str, objective: str, role_arn: str, image: str, bucket: str) -> dict:
    def channel(label: str) -> dict:
        return {"ChannelName": label, "ContentType": "text/csv", "CompressionType": "None",
                "DataSource": {"S3DataSource": {
                    "S3DataType": "S3Prefix", "S3Uri": f"s3://{bucket}/{label}/",
                    "S3DataDistributionType": "FullyReplicated"}}}

    return {
        "HyperParameterTuningJobName": name,
        "HyperParameterTuningJobConfig": {
            "Strategy": "Random",
            "HyperParameterTuningJobObjective": {"Type": "Minimize", "MetricName": objective},
            "ResourceLimits": {"MaxNumberOfTrainingJobs": 2, "MaxParallelTrainingJobs": 2},
            "ParameterRanges": {"ContinuousParameterRanges": [
                {"Name": "eta", "MinValue": "0.2", "MaxValue": "0.6", "ScalingType": "Linear"}]},
            "TrainingJobEarlyStoppingType": "Auto",
        },
        # No MetricDefinitions: the built-in algorithm declares its own metrics.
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


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:metrics", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With MetricDefinitions omitted, a built-in algorithm's tuning objective must be a metric it
    emits: an unknown name is refused as ValidationException, the emitted one tunes to Completed
    and the best job's final objective value lies within its CloudWatch datapoints.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/automatic-model-tuning-define-metrics-variables.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/view-train-metrics.html
    """
    image_account = _XGBOOST_REGISTRY.get(ctx.region)
    assert image_account, f"no built-in XGBoost image registry is listed for Region {ctx.region!r}"
    image = f"{image_account}.dkr.ecr.{ctx.region}.amazonaws.com/sagemaker-xgboost:1.7-1"
    s3, iam = ctx.client("s3"), ctx.client("iam")
    sm, cw, logs = ctx.client("sagemaker"), ctx.client("cloudwatch"), ctx.client("logs")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="train/data.csv", Body=_csv(1))
    s3.put_object(Bucket=bucket, Key="validation/data.csv", Body=_csv(4))
    role_arn = _make_role(ctx, iam, bucket, image_account)

    refused = ctx.unique_name(_PREFIX)
    ctx.on_cleanup(lambda: _retire_tuning_job(sm, refused))
    got = _settled_refusal(lambda: sm.create_hyper_parameter_tuning_job(
        **_request(refused, _UNKNOWN_OBJECTIVE, role_arn, image, bucket)))
    expected = ("ValidationException",
                f"The objective metric for the hyperparameter tuning job, [{_UNKNOWN_OBJECTIVE}], "
                f"isn\u2019t valid for the [{image}] algorithm. Choose a valid objective metric.")
    assert got == expected, f"an objective the built-in algorithm never emits was refused with {got!r}"
    absent = _refusal(lambda: sm.describe_hyper_parameter_tuning_job(
        HyperParameterTuningJobName=refused))
    assert absent == ("ResourceNotFound", f"Amazon SageMaker can't find a tuning job called {refused}. Type another name."), (
        f"the refused tuning job reads back as {absent!r}")

    name = ctx.unique_name(_PREFIX)
    ctx.on_cleanup(lambda: _delete_training_log_streams(logs, name))
    ctx.on_cleanup(lambda: _retire_tuning_job(sm, name))
    _send(lambda: sm.create_hyper_parameter_tuning_job(
        **_request(name, _OBJECTIVE, role_arn, image, bucket)))

    final = _wait_terminal(ctx, sm, name)
    assert final["HyperParameterTuningJobStatus"] == "Completed", (
        f"tuning job ended {final['HyperParameterTuningJobStatus']!r}: {final.get('FailureReason')!r}")
    assert final["HyperParameterTuningJobConfig"]["TrainingJobEarlyStoppingType"] == "Auto", (
        f"early stopping reads back as {final['HyperParameterTuningJobConfig']!r}")

    scored = [c for c in _children(sm, name) if c.get("ObjectiveStatus") == "Succeeded"]
    assert scored, "no training job of the tuning job had its objective evaluated"
    best = final["BestTrainingJob"]
    lowest = min(c["FinalHyperParameterTuningJobObjectiveMetric"]["Value"] for c in scored)
    best_value = best["FinalHyperParameterTuningJobObjectiveMetric"]["Value"]
    assert best["FinalHyperParameterTuningJobObjectiveMetric"]["MetricName"] == _OBJECTIVE, (
        f"best job's objective is {best['FinalHyperParameterTuningJobObjectiveMetric']!r}")
    assert best_value == lowest, (
        f"best objective {best_value!r} is not the lowest of the scored jobs ({lowest!r})")

    job = sm.describe_training_job(TrainingJobName=best["TrainingJobName"])
    emitted = {m["MetricName"]: m["Value"] for m in job.get("FinalMetricDataList", [])}
    assert _OBJECTIVE in emitted, f"best training job reports final metrics {sorted(emitted)!r}"
    assert math.isclose(emitted[_OBJECTIVE], best_value, rel_tol=1e-6, abs_tol=1e-9), (
        f"training job's final {_OBJECTIVE} is {emitted[_OBJECTIVE]!r}, tuning reports {best_value!r}")

    final_value = emitted[_OBJECTIVE]
    # The job reports the value as a 32-bit float; CloudWatch holds the logged decimal.
    slack = 1e-6 * max(1.0, abs(final_value))
    dims = [{"Name": "TrainingJobName", "Value": best["TrainingJobName"]}]
    start = job["TrainingStartTime"] - datetime.timedelta(minutes=5)
    end = job["TrainingEndTime"] + datetime.timedelta(minutes=10)
    # The algorithm's own metric and the tuning objective series both carry the final value.
    for metric in (_OBJECTIVE, "ObjectiveMetric"):
        deadline = time.monotonic() + min(600.0, _left(ctx))
        delay = 2.0
        while True:
            points = cw.get_metric_statistics(
                Namespace="/aws/sagemaker/TrainingJobs", MetricName=metric, Dimensions=dims,
                StartTime=start, EndTime=end, Period=60, Statistics=["Minimum", "Maximum"])["Datapoints"]
            low = min((p["Minimum"] for p in points), default=None)
            high = max((p["Maximum"] for p in points), default=None)
            if low is not None and low - slack <= final_value <= high + slack:
                break
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"CloudWatch holds {len(points)} datapoints of {metric} for the best training job, "
                    f"spanning {low!r}..{high!r}, which do not bracket its final value {final_value!r}")
            time.sleep(delay)
            delay = min(delay * 2, 20.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

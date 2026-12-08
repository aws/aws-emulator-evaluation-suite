"""scheduled-shadow-test-described-then-deleted-endpoint-kept."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'scheduled-shadow-test-described-then-deleted-endpoint-kept'
GROUP = 'inference-experiment'
SERVICES = ['sagemaker', 's3', 'iam']

_BUDGET_S = 1800.0

#: Registry account of the AWS-published XGBoost framework image in each Region.
_XGBOOST_REGISTRY = {
    "us-east-1": "683313688378",
    "us-east-2": "257758044811",
    "us-west-1": "746614075791",
    "us-west-2": "246618743249",
    "eu-west-1": "141502667606",
    "eu-central-1": "492215442770",
    "ap-northeast-1": "354813040037",
    "ap-southeast-2": "783357654285",
}

_EXPERIMENT_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:inference-experiment/.+$")
_HOSTING = {"InstanceType": "ml.t2.medium", "InstanceCount": 1}


def _left(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return _BUDGET_S if left is None else max(floor_s, left)


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; back off from 2 s to 15 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _make_role(ctx, iam, bucket: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-shadow-role-")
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
    partition = arn.split(":")[1]
    scope = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage",
                        "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams", "cloudwatch:PutMetricData"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": "sagemaker:*", "Resource": f"{scope}:*"},
            {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": arn,
             "Condition": {"StringEquals": {"iam:PassedToService": "sagemaker.amazonaws.com"}}},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="shadow-test", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="shadow-test"), "NoSuchEntity"))
    return name, arn


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-shadow-data-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _train(ctx, sm, role_arn: str, bucket: str, image: str) -> str:
    """Train a tiny regression model on synthetic rows and return its artifact URI."""
    job = ctx.unique_name("sim2real-shadow-train-")
    rows = "\n".join(f"{2 * i + 1},{i}" for i in range(40)) + "\n"
    ctx.client("s3").put_object(Bucket=bucket, Key="train/rows.csv", Body=rows.encode())
    request = dict(
        TrainingJobName=job,
        RoleArn=role_arn,
        AlgorithmSpecification={"TrainingImage": image, "TrainingInputMode": "File"},
        HyperParameters={"objective": "reg:squarederror", "num_round": "3"},
        InputDataConfig=[{
            "ChannelName": "train",
            "ContentType": "text/csv",
            "DataSource": {"S3DataSource": {"S3DataType": "S3Prefix",
                                            "S3Uri": f"s3://{bucket}/train/",
                                            "S3DataDistributionType": "FullyReplicated"}},
        }],
        OutputDataConfig={"S3OutputPath": f"s3://{bucket}/output/"},
        ResourceConfig={"InstanceType": "ml.m5.large", "InstanceCount": 1, "VolumeSizeInGB": 5},
        StoppingCondition={"MaxRuntimeInSeconds": 900},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # A role created moments ago may not be assumable yet: retry its first use, bounded.
    for attempt in range(10):
        try:
            sm.create_training_job(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _stop_training(sm, job))
    final = _poll(
        lambda: sm.describe_training_job(TrainingJobName=job),
        lambda d: d["TrainingJobStatus"] in ("Completed", "Failed", "Stopped"),
        min(900.0, _left(ctx, 300.0)), "training job",
    )
    assert final["TrainingJobStatus"] == "Completed", (
        f"training job ended {final['TrainingJobStatus']!r}: {final.get('FailureReason')!r}"
    )
    return final["ModelArtifacts"]["S3ModelArtifacts"]


def _stop_training(sm, job: str) -> None:
    status = sm.describe_training_job(TrainingJobName=job)["TrainingJobStatus"]
    if status == "InProgress":
        sm.stop_training_job(TrainingJobName=job)
    _poll(lambda: sm.describe_training_job(TrainingJobName=job)["TrainingJobStatus"],
          lambda s: s in ("Completed", "Failed", "Stopped"), 600.0, "training job stop")


def _delete_endpoint(sm, name: str, own: str, adopted: set[str]) -> None:
    """Delete once the endpoint is out of a transition, wait until it is gone, then delete the
    endpoint configs the shadow test put it on."""
    try:
        adopted.add(sm.describe_endpoint(EndpointName=name)["EndpointConfigName"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    _delete_endpoint_only(sm, name)
    for config in sorted(adopted - {own}):
        try:
            sm.delete_endpoint_config(EndpointConfigName=config)
        except ClientError as exc:
            if not exc.response["Error"]["Message"].startswith("Could not find endpoint config"):
                raise


def _delete_endpoint_only(sm, name: str) -> None:

    def status():
        try:
            return sm.describe_endpoint(EndpointName=name)["EndpointStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return "Gone"
            raise

    current = _poll(status, lambda s: s not in ("Creating", "Updating", "SystemUpdating",
                                                "RollingBack"), 900.0, "endpoint transition")
    if current == "Gone":
        return
    if current != "Deleting":
        sm.delete_endpoint(EndpointName=name)
    _poll(status, lambda s: s == "Gone", 900.0, "endpoint deletion")


def _settle_and_delete_experiment(sm, name: str) -> None:
    """Wait out a transition, cancel a started experiment, then delete it."""

    def status():
        try:
            return sm.describe_inference_experiment(Name=name)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return "Gone"
            raise

    moving = ("Creating", "Updating", "Starting", "Stopping")
    current = _poll(status, lambda s: s not in moving, 900.0, "experiment transition")
    if current == "Gone":
        return
    if current == "Running":
        sm.stop_inference_experiment(
            Name=name, DesiredState="Cancelled",
            ModelVariantActions={"primary": "Retain", "candidate": "Remove"},
        )
        _poll(status, lambda s: s not in moving + ("Running",), 900.0, "experiment stop")
    sm.delete_inference_experiment(Name=name)


def _variants(endpoint: dict) -> tuple[str, list[str], list[str]]:
    """(status, production variant names, shadow variant names) of a DescribeEndpoint answer."""
    return (
        endpoint["EndpointStatus"],
        sorted(v["VariantName"] for v in endpoint.get("ProductionVariants", [])),
        sorted(v["VariantName"] for v in endpoint.get("ShadowProductionVariants", [])),
    )


def _listed(sm, name: str) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        args = {"NameContains": name}
        if token:
            args["NextToken"] = token
        page = sm.list_inference_experiments(**args)
        names |= {e["Name"] for e in page.get("InferenceExperiments", [])}
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A shadow test scheduled for later is Created with its settings echoed and its shadow variant
    on the endpoint; its delete removes only the test, and the endpoint keeps both variants.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/shadow-tests-create.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/shadow-tests-view-monitor-edit-delete.html
    """
    sm, s3, iam = ctx.client("sagemaker"), ctx.client("s3"), ctx.client("iam")
    registry = _XGBOOST_REGISTRY.get(ctx.region)
    assert registry, f"no XGBoost framework image registry known for region {ctx.region!r}"
    image = f"{registry}.dkr.ecr.{ctx.region}.amazonaws.com/sagemaker-xgboost:1.7-1"

    bucket = _make_bucket(ctx, s3)
    _, role_arn = _make_role(ctx, iam, bucket)
    artifact = _train(ctx, sm, role_arn, bucket, image)

    model = ctx.unique_name("sim2real-shadow-model-")
    sm.create_model(ModelName=model, ExecutionRoleArn=role_arn,
                    PrimaryContainer={"Image": image, "ModelDataUrl": artifact},
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: sm.delete_model(ModelName=model))

    config = ctx.unique_name("sim2real-shadow-cfg-")
    sm.create_endpoint_config(
        EndpointConfigName=config,
        ProductionVariants=[{"VariantName": "primary", "ModelName": model,
                             "InitialInstanceCount": 1, "InstanceType": "ml.t2.medium"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: sm.delete_endpoint_config(EndpointConfigName=config))

    endpoint = ctx.unique_name("sim2real-shadow-ep-")
    sm.create_endpoint(EndpointName=endpoint, EndpointConfigName=config,
                       Tags=[{"Key": "sim2real", "Value": CHECK}])
    adopted: set[str] = set()
    ctx.on_cleanup(lambda: _delete_endpoint(sm, endpoint, config, adopted))
    ep = _poll(lambda: sm.describe_endpoint(EndpointName=endpoint),
               lambda d: d["EndpointStatus"] in ("InService", "Failed"),
               min(1200.0, _left(ctx, 300.0)), "endpoint creation")
    assert ep["EndpointStatus"] == "InService", (
        f"endpoint ended {ep['EndpointStatus']!r}: {ep.get('FailureReason')!r}"
    )

    start = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)).replace(
        microsecond=0)
    end = start + datetime.timedelta(days=1)
    variants = [
        {"ModelName": model, "VariantName": name,
         "InfrastructureConfig": {"InfrastructureType": "RealTimeInference",
                                  "RealTimeInferenceConfig": dict(_HOSTING)}}
        for name in ("primary", "candidate")
    ]
    shadow = {"SourceModelVariantName": "primary",
              "ShadowModelVariants": [{"ShadowModelVariantName": "candidate",
                                       "SamplingPercentage": 25}]}
    experiment = ctx.unique_name("sim2real-shadow-test-")
    created = sm.create_inference_experiment(
        Name=experiment, Type="ShadowMode", RoleArn=role_arn, EndpointName=endpoint,
        Description="replicates a quarter of requests to the candidate variant",
        Schedule={"StartTime": start, "EndTime": end},
        ModelVariants=variants, ShadowModeConfig=shadow,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _settle_and_delete_experiment(sm, experiment))
    arn = created["InferenceExperimentArn"]
    assert _EXPERIMENT_ARN.match(arn), f"CreateInferenceExperiment returned ARN {arn!r}"
    assert arn.endswith(f":inference-experiment/{experiment}"), (
        f"experiment ARN {arn!r} does not end with its name"
    )

    desc = _poll(lambda: sm.describe_inference_experiment(Name=experiment),
                 lambda d: d["Status"] != "Creating", min(900.0, _left(ctx, 120.0)),
                 "experiment creation")
    assert desc["Status"] == "Created", (
        f"a test scheduled two days out is {desc['Status']!r}, expected 'Created': "
        f"{desc.get('StatusReason')!r}"
    )
    assert (desc["Arn"], desc["Name"], desc["Type"]) == (arn, experiment, "ShadowMode"), (
        f"identity read back as {(desc['Arn'], desc['Name'], desc['Type'])!r}"
    )
    assert desc.get("RoleArn") == role_arn, f"RoleArn read back as {desc.get('RoleArn')!r}"
    assert desc.get("Description") == "replicates a quarter of requests to the candidate variant", (
        f"Description read back as {desc.get('Description')!r}"
    )
    sched = desc.get("Schedule", {})
    got = (sched.get("StartTime"), sched.get("EndTime"))
    assert got == (start, end), f"Schedule read back as {got!r}, sent {(start, end)!r}"
    meta = desc["EndpointMetadata"]
    serving = _poll(lambda: sm.describe_endpoint(EndpointName=endpoint),
                    lambda d: d["EndpointStatus"] in ("InService", "Failed"),
                    min(900.0, _left(ctx, 120.0)), "endpoint update")
    adopted.add(serving["EndpointConfigName"])
    assert _variants(serving) == ("InService", ["primary"], ["candidate"]), (
        f"while the test waits for its start the endpoint reads {_variants(serving)!r}"
    )
    assert (meta.get("EndpointName"), meta.get("EndpointConfigName")) == (
        endpoint, serving["EndpointConfigName"]), (
        f"EndpointMetadata names {meta!r}; the endpoint is on {serving['EndpointConfigName']!r}"
    )
    echoed = {v["VariantName"]: (v["ModelName"], v["InfrastructureConfig"])
              for v in desc["ModelVariants"]}
    assert echoed == {v["VariantName"]: (model, v["InfrastructureConfig"]) for v in variants}, (
        f"ModelVariants read back as {echoed!r}"
    )
    assert desc.get("ShadowModeConfig") == shadow, (
        f"ShadowModeConfig read back as {desc.get('ShadowModeConfig')!r}"
    )

    listed = _poll(lambda: _listed(sm, experiment), lambda n: experiment in n, 120.0,
                   "experiment listing")
    assert experiment in listed, f"ListInferenceExperiments returned {sorted(listed)!r}"

    deleted = sm.delete_inference_experiment(Name=experiment)
    assert deleted["InferenceExperimentArn"] == arn, (
        f"DeleteInferenceExperiment returned {deleted['InferenceExperimentArn']!r}, created {arn!r}"
    )

    code, message = _error(lambda: sm.describe_inference_experiment(Name=experiment))
    # Only the two ends are graded; the test's name sits between them.
    assert code == "ResourceNotFound" and message.startswith("InferenceExperiment ") and message.endswith(f" not found for account {ctx.account}"), (
        f"describing the deleted test answered {code!r} with a message not naming it as not found"
    )
    remaining = _poll(lambda: _listed(sm, experiment), lambda n: experiment not in n, 120.0,
                      "experiment unlisting")
    assert experiment not in remaining, f"deleted test still lists: {sorted(remaining)!r}"

    after = sm.describe_endpoint(EndpointName=endpoint)
    adopted.add(after["EndpointConfigName"])
    assert _variants(after) == ("InService", ["primary"], ["candidate"]), (
        f"after the test's delete the endpoint reads {_variants(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

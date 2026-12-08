"""runtime-config-update-of-unknown-component-rejected."""
from __future__ import annotations

import io
import json
import re
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-config-update-of-unknown-component-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]

_HOST_TYPE = "ml.c5.large"
_CORES_PER_COPY = 0.5
_MEMORY_PER_COPY_MB = 1024
_PROVISION_CAP_S = 1500.0
_DELETE_CAP_S = 600.0
_ROLE_SETTLE_CAP_S = 180.0
_MISSING_PREFIX = 'Could not find inference component "arn:aws'


def _undo(delete, *gone_codes: str):
    """Cleanup that runs ``delete()`` and tolerates only the codes meaning the resource is gone."""

    def run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run


def _not_found(exc: ClientError) -> bool:
    """SageMaker reports an absent endpoint, config or component as a ValidationException."""
    err = exc.response["Error"]
    return err["Code"] == "ValidationException" and err.get("Message", "").startswith("Could not find")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 90.0))


def _until(read, ready, *, budget_s: float, label: str):
    """Repeat ``read()`` until ``ready`` accepts its value, backing off up to 30 s between reads."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _until_missing(read, *, budget_s: float, label: str) -> None:
    """Repeat ``read()`` until SageMaker reports the resource missing."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if _not_found(exc):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} was still readable {budget_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_log_group(logs, name: str, *, clean_reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until it reads absent ``clean_reads`` times in a row."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s:.0f}s")
            time.sleep(2.0)


def _artifact_tarball() -> bytes:
    """A gzip tar with one small file, unpacked by the hosting container into its model directory."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        data = b"sample artifact for one hosted copy\n"
        entry = tarfile.TarInfo("artifact.bin")
        entry.size = len(data)
        tar.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _with_new_role(call, *, budget_s: float):
    """Run ``call`` again while SageMaker cannot yet use a role created moments ago (10 tries)."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "").lower()
            settling = err["Code"] == "ValidationException" and any(
                word in text for word in ("role", "assume", "access")
            )
            if not settling or attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("the role retry loop ended without a result")


def _execution_role(ctx, iam, bucket: str, labels: list) -> str:
    """A SageMaker hosting role with an inline policy: image pull, its bucket, its log groups."""
    name = ctx.unique_name("sim2real-rcu-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=labels)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchGetImage",
                ],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/*",
            },
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="serve", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="serve"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateInferenceComponentRuntimeConfig succeeds on a running component and raises its copy
    count, while the same call naming a component that does not exist is refused with a
    ValidationException naming that component's ARN, changes nothing and creates no component."""
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-rcu-data-").lower()[:63]
    # CreateBucket takes no LocationConstraint in us-east-1, the S3 default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="served/model.tar.gz", Body=_artifact_tarball())

    role_arn = _execution_role(ctx, iam, bucket, labels)

    endpoint = ctx.unique_name("sim2real-rcu-ep-")[:63]
    config = ctx.unique_name("sim2real-rcu-cfg-")[:63]
    present = ctx.unique_name("sim2real-rcu-live-")[:63]
    absent = ctx.unique_name("sim2real-rcu-none-")[:63]

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/sagemaker/InferenceComponents/{present}"))
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/sagemaker/Endpoints/{endpoint}"))

    _with_new_role(
        lambda: sm.create_endpoint_config(
            EndpointConfigName=config,
            ExecutionRoleArn=role_arn,
            ProductionVariants=[{"VariantName": "main", "InstanceType": _HOST_TYPE, "InitialInstanceCount": 1}],
            Tags=labels,
        ),
        budget_s=_ROLE_SETTLE_CAP_S,
    )
    ctx.on_cleanup(lambda: _delete_config(sm, config))

    sm.create_endpoint(EndpointName=endpoint, EndpointConfigName=config, Tags=labels)
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, sm, endpoint))
    ep = _until(
        lambda: sm.describe_endpoint(EndpointName=endpoint),
        lambda d: d["EndpointStatus"] in ("InService", "Failed"),
        budget_s=_budget(ctx, _PROVISION_CAP_S),
        label="endpoint InService",
    )
    assert ep["EndpointStatus"] == "InService", (
        f"expected the endpoint to reach InService, got {ep['EndpointStatus']!r}: {ep.get('FailureReason')!r}"
    )

    # An AWS Deep Learning Containers CPU inference image, published in every commercial Region.
    image = f"763104351884.dkr.ecr.{ctx.region}.amazonaws.com/pytorch-inference:1.12.1-cpu-py38"
    made = _with_new_role(
        lambda: sm.create_inference_component(
            InferenceComponentName=present,
            EndpointName=endpoint,
            VariantName="main",
            Specification={
                "Container": {"Image": image, "ArtifactUrl": f"s3://{bucket}/served/model.tar.gz"},
                "ComputeResourceRequirements": {
                    "NumberOfCpuCoresRequired": _CORES_PER_COPY,
                    "MinMemoryRequiredInMb": _MEMORY_PER_COPY_MB,
                },
            },
            RuntimeConfig={"CopyCount": 1},
            Tags=labels,
        ),
        budget_s=_ROLE_SETTLE_CAP_S,
    )
    ctx.on_cleanup(lambda: _delete_component(ctx, sm, present))
    live_arn = made["InferenceComponentArn"]
    arn_shape = rf"arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:\d{{12}}:inference-component/{re.escape(present)}"
    assert re.fullmatch(arn_shape, live_arn, flags=re.IGNORECASE), (
        f"expected an inference-component ARN ending in the component's name, got one of length {len(live_arn)}"
    )

    def read_live():
        return sm.describe_inference_component(InferenceComponentName=present)

    first = _until(
        read_live,
        lambda d: d["InferenceComponentStatus"] in ("InService", "Failed"),
        budget_s=_budget(ctx, _PROVISION_CAP_S),
        label="component InService",
    )
    assert first["InferenceComponentStatus"] == "InService", (
        f"expected the component to reach InService, got {first['InferenceComponentStatus']!r}: "
        f"{first.get('FailureReason')!r}"
    )

    # Positive control: the identical call on the component that exists is accepted and applied.
    accepted = sm.update_inference_component_runtime_config(
        InferenceComponentName=present, DesiredRuntimeConfig={"CopyCount": 2}
    )
    assert accepted["InferenceComponentArn"] == live_arn, (
        "expected the accepted update to return the existing component's ARN, got a different value "
        f"of length {len(accepted['InferenceComponentArn'])}"
    )
    scaled = _until(
        read_live,
        lambda d: d["InferenceComponentStatus"] == "Failed"
        or (d["InferenceComponentStatus"] == "InService" and d["RuntimeConfig"]["CurrentCopyCount"] == 2),
        budget_s=_budget(ctx, _PROVISION_CAP_S),
        label="two running copies",
    )
    assert scaled["InferenceComponentStatus"] == "InService", (
        f"expected the component to stay InService at two copies, got {scaled['InferenceComponentStatus']!r}: "
        f"{scaled.get('FailureReason')!r}"
    )
    assert scaled["RuntimeConfig"]["DesiredCopyCount"] == 2, (
        f"expected DesiredCopyCount 2 after the accepted update, got {scaled['RuntimeConfig']['DesiredCopyCount']!r}"
    )

    # The refusal: the same request naming a component no one created.
    code, message = _refusal(
        lambda: sm.update_inference_component_runtime_config(
            InferenceComponentName=absent, DesiredRuntimeConfig={"CopyCount": 1}
        )
    )
    assert code == "ValidationException", f"expected ValidationException for the unknown component, got {code!r}"
    tail = f':inference-component/{absent}".'
    assert message.startswith(_MISSING_PREFIX) and message.endswith(tail), (
        f"expected a message of the form 'Could not find inference component \"<ARN of the unknown name>\".', "
        f"got one of length {len(message)} starting {message[:len(_MISSING_PREFIX)]!r} "
        f"and ending {message[-len(tail):]!r}"
    )

    on_endpoint = sm.list_inference_components(EndpointNameEquals=endpoint)["InferenceComponents"]
    names = sorted(c["InferenceComponentName"] for c in on_endpoint)
    assert names == [present], f"expected the endpoint to list only its own component, got {len(names)} entries"
    assert sm.list_inference_components(NameContains=absent)["InferenceComponents"] == [], (
        "expected the refused update to leave no component under the unknown name"
    )
    unchanged = read_live()["RuntimeConfig"]
    assert (unchanged["DesiredCopyCount"], unchanged["CurrentCopyCount"]) == (2, 2), (
        f"expected the existing component to keep two desired and two running copies, got "
        f"{unchanged['DesiredCopyCount']!r} desired, {unchanged['CurrentCopyCount']!r} running"
    )

    read_code, read_message = _refusal(lambda: sm.describe_inference_component(InferenceComponentName=absent))
    assert read_code == "ValidationException", f"expected a read of the unknown name to be refused, got {read_code!r}"
    assert read_message.startswith(_MISSING_PREFIX) and read_message.endswith(tail), (
        f"expected the read to be refused with the same not-found form, got one of length {len(read_message)} "
        f"starting {read_message[:len(_MISSING_PREFIX)]!r}"
    )


def _delete_config(sm, config: str) -> None:
    try:
        sm.delete_endpoint_config(EndpointConfigName=config)
    except ClientError as exc:
        if not _not_found(exc):
            raise


def _delete_component(ctx, sm, component: str) -> None:
    try:
        sm.delete_inference_component(InferenceComponentName=component)
    except ClientError as exc:
        if _not_found(exc):
            return
        raise
    _until_missing(
        lambda: sm.describe_inference_component(InferenceComponentName=component),
        budget_s=_budget(ctx, _DELETE_CAP_S),
        label="inference component",
    )


def _delete_endpoint(ctx, sm, endpoint: str) -> None:
    try:
        sm.delete_endpoint(EndpointName=endpoint)
    except ClientError as exc:
        if _not_found(exc):
            return
        raise
    _until_missing(
        lambda: sm.describe_endpoint(EndpointName=endpoint),
        budget_s=_budget(ctx, _DELETE_CAP_S),
        label="endpoint",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

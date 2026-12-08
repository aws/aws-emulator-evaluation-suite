"""inference-component-spec-and-copy-count-updates-apply."""
from __future__ import annotations

import io
import json
import tarfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inference-component-spec-and-copy-count-updates-apply"
GROUP = "state-machine"
SERVICES = ["sagemaker"]

_WAIT_BUDGET_S = 1500.0
_ROLE_RETRY_TIMEOUT_S = 180.0
_TEARDOWN_WAIT_S = 600.0
_INSTANCE_TYPE = "ml.c5.large"
_FIRST_MEMORY_MB = 1024
_UPDATED_MEMORY_MB = 768
_CPU_CORES = 0.5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _is_missing(exc: ClientError) -> bool:
    """SageMaker answers a read of an absent endpoint or component with this validation error."""
    err = exc.response["Error"]
    return err["Code"] == "ValidationException" and err.get("Message", "").startswith("Could not find")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 60.0))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds, backing off from 2 s to 30 s; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: condition not met within {budget_s:.0f}s, last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _gone(read, *, budget_s: float, what: str) -> None:
    """Read until the resource is reported missing; raise if it is still there at the deadline."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if _is_missing(exc):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after {budget_s:.0f}s of waiting for its delete")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _model_archive() -> bytes:
    """A small gzip tar the hosting container unpacks into its model directory."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        body = b"placeholder weights for a hosting test\n"
        info = tarfile.TarInfo("weights.txt")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _hosting_role(ctx, iam, bucket: str, tag_list: list) -> str:
    role_name = ctx.unique_name("sim2real-ichost-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real hosting role for one inference component endpoint",
        Tags=tag_list,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchCheckLayerAvailability",
                ],
                "Resource": "*",
            },
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "logs:DescribeLogStreams",
                ],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/sagemaker/*",
            },
            {"Effect": "Allow", "Action": ["cloudwatch:PutMetricData"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="hosting", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="hosting"), "NoSuchEntity")
    )
    return arn


def _retry_role_use(call, *, budget_s: float):
    """Retry ``call`` while a just-created role is not yet assumable, at most 10 attempts."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            msg = err.get("Message", "")
            propagating = err["Code"] == "ValidationException" and (
                "assume" in msg.lower() or "role" in msg.lower() or "access" in msg.lower()
            )
            if not propagating or attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable: the retry loop returns or raises")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateInferenceComponent replaces a running component's compute requirements and
    UpdateInferenceComponentRuntimeConfig raises its copy count; both return the component's
    ARN, and each change is what DescribeInferenceComponent reads once it is InService again."""
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-ic-model-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="model/model.tar.gz", Body=_model_archive())
    artifact_url = f"s3://{bucket}/model/model.tar.gz"

    role_arn = _hosting_role(ctx, iam, bucket, tag_list)

    endpoint = ctx.unique_name("sim2real-ic-ep-")[:63]
    config = ctx.unique_name("sim2real-ic-cfg-")[:63]
    component = ctx.unique_name("sim2real-ic-")[:63]
    variant = "primary"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/sagemaker/InferenceComponents/{component}"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/sagemaker/Endpoints/{endpoint}"))

    _retry_role_use(
        lambda: sm.create_endpoint_config(
            EndpointConfigName=config,
            ExecutionRoleArn=role_arn,
            ProductionVariants=[
                {"VariantName": variant, "InstanceType": _INSTANCE_TYPE, "InitialInstanceCount": 1}
            ],
            Tags=tag_list,
        ),
        budget_s=_ROLE_RETRY_TIMEOUT_S,
    )
    ctx.on_cleanup(lambda: _delete_config(sm, config))

    sm.create_endpoint(EndpointName=endpoint, EndpointConfigName=config, Tags=tag_list)
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, sm, endpoint))

    ep = _poll(
        lambda: sm.describe_endpoint(EndpointName=endpoint),
        lambda d: d["EndpointStatus"] in ("InService", "Failed"),
        budget_s=_wait_s(ctx, _WAIT_BUDGET_S),
        what="endpoint reaching InService",
    )
    assert ep["EndpointStatus"] == "InService", (
        f"expected the endpoint to reach InService, got {ep['EndpointStatus']!r}: {ep.get('FailureReason')!r}"
    )

    # A deep learning container image AWS publishes for CPU inference in every commercial Region.
    image = f"763104351884.dkr.ecr.{ctx.region}.amazonaws.com/pytorch-inference:1.12.1-cpu-py38"
    container = {"Image": image, "ArtifactUrl": artifact_url}
    created = _retry_role_use(
        lambda: sm.create_inference_component(
            InferenceComponentName=component,
            EndpointName=endpoint,
            VariantName=variant,
            Specification={
                "Container": container,
                "ComputeResourceRequirements": {
                    "NumberOfCpuCoresRequired": _CPU_CORES,
                    "MinMemoryRequiredInMb": _FIRST_MEMORY_MB,
                },
            },
            RuntimeConfig={"CopyCount": 1},
            Tags=tag_list,
        ),
        budget_s=_ROLE_RETRY_TIMEOUT_S,
    )
    ctx.on_cleanup(lambda: _delete_component(ctx, sm, component))
    ic_arn = created["InferenceComponentArn"]
    arn_prefix = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:inference-component/"
    assert ic_arn.lower() == (arn_prefix + component).lower(), (
        f"expected CreateInferenceComponent to return an ARN of the form "
        f"{arn_prefix}<component name>, got one of length {len(ic_arn)} starting {ic_arn[:len(arn_prefix)]!r}"
    )

    def describe():
        return sm.describe_inference_component(InferenceComponentName=component)

    first = _poll(
        describe,
        lambda d: d["InferenceComponentStatus"] in ("InService", "Failed"),
        budget_s=_wait_s(ctx, _WAIT_BUDGET_S),
        what="inference component reaching InService",
    )
    assert first["InferenceComponentStatus"] == "InService", (
        f"expected the component to reach InService, got {first['InferenceComponentStatus']!r}: "
        f"{first.get('FailureReason')!r}"
    )

    updated = sm.update_inference_component(
        InferenceComponentName=component,
        Specification={
            "Container": container,
            "ComputeResourceRequirements": {
                "NumberOfCpuCoresRequired": _CPU_CORES,
                "MinMemoryRequiredInMb": _UPDATED_MEMORY_MB,
            },
        },
    )
    assert updated["InferenceComponentArn"] == ic_arn, (
        "expected UpdateInferenceComponent to return the component's own ARN, got a different value "
        f"of length {len(updated['InferenceComponentArn'])}"
    )

    after_spec = _poll(
        describe,
        lambda d: d["InferenceComponentStatus"] == "Failed"
        or (
            d["InferenceComponentStatus"] == "InService"
            and d["Specification"]["ComputeResourceRequirements"]["MinMemoryRequiredInMb"] == _UPDATED_MEMORY_MB
        ),
        budget_s=_wait_s(ctx, _WAIT_BUDGET_S),
        what="specification update applying",
    )
    assert after_spec["InferenceComponentStatus"] == "InService", (
        f"expected the component to return to InService after the update, got "
        f"{after_spec['InferenceComponentStatus']!r}: {after_spec.get('FailureReason')!r}"
    )
    reqs = after_spec["Specification"]["ComputeResourceRequirements"]
    assert reqs["NumberOfCpuCoresRequired"] == _CPU_CORES, (
        f"expected the CPU requirement to stay {_CPU_CORES}, got {reqs.get('NumberOfCpuCoresRequired')!r}"
    )
    echoed = after_spec["Specification"]["Container"]
    assert echoed.get("ArtifactUrl") == artifact_url, (
        f"expected the updated container to keep ArtifactUrl {artifact_url!r}, got {echoed.get('ArtifactUrl')!r}"
    )
    rc = after_spec["RuntimeConfig"]
    assert (rc["DesiredCopyCount"], rc["CurrentCopyCount"]) == (1, 1), (
        f"expected one desired and one running copy after the specification update, got "
        f"{rc['DesiredCopyCount']!r} desired, {rc['CurrentCopyCount']!r} running"
    )

    scaled = sm.update_inference_component_runtime_config(
        InferenceComponentName=component, DesiredRuntimeConfig={"CopyCount": 2}
    )
    assert scaled["InferenceComponentArn"] == ic_arn, (
        "expected UpdateInferenceComponentRuntimeConfig to return the component's own ARN, got a "
        f"different value of length {len(scaled['InferenceComponentArn'])}"
    )
    after_scale = _poll(
        describe,
        lambda d: d["InferenceComponentStatus"] == "Failed"
        or (d["InferenceComponentStatus"] == "InService" and d["RuntimeConfig"]["CurrentCopyCount"] == 2),
        budget_s=_wait_s(ctx, _WAIT_BUDGET_S),
        what="copy count reaching 2",
    )
    assert after_scale["InferenceComponentStatus"] == "InService", (
        f"expected the component to stay InService while scaling, got "
        f"{after_scale['InferenceComponentStatus']!r}: {after_scale.get('FailureReason')!r}"
    )
    assert after_scale["RuntimeConfig"]["DesiredCopyCount"] == 2, (
        f"expected DesiredCopyCount 2, got {after_scale['RuntimeConfig']['DesiredCopyCount']!r}"
    )
    kept = after_scale["Specification"]["ComputeResourceRequirements"]["MinMemoryRequiredInMb"]
    assert kept == _UPDATED_MEMORY_MB, (
        f"expected the copy-count change to keep the updated memory requirement {_UPDATED_MEMORY_MB}, got {kept!r}"
    )

    listed = sm.list_inference_components(EndpointNameEquals=endpoint)["InferenceComponents"]
    own = [c for c in listed if c["InferenceComponentName"] == component]
    assert len(own) == 1 and own[0]["InferenceComponentArn"] == ic_arn, (
        f"expected the endpoint's component list to hold this component once, got {len(own)} matching entries"
    )
    assert own[0]["InferenceComponentStatus"] == "InService", (
        f"expected the listed component to read InService, got {own[0]['InferenceComponentStatus']!r}"
    )

    sm.delete_inference_component(InferenceComponentName=component)
    _gone(describe, budget_s=_wait_s(ctx, _TEARDOWN_WAIT_S), what="inference component")
    remaining = sm.list_inference_components(EndpointNameEquals=endpoint)["InferenceComponents"]
    assert component not in [c["InferenceComponentName"] for c in remaining], (
        f"expected the deleted component to be absent from the endpoint's list, got "
        f"{[c['InferenceComponentName'] for c in remaining]!r}"
    )


def _delete_config(sm, config: str) -> None:
    try:
        sm.delete_endpoint_config(EndpointConfigName=config)
    except ClientError as exc:
        if not _is_missing(exc):
            raise


def _delete_component(ctx, sm, component: str) -> None:
    try:
        sm.delete_inference_component(InferenceComponentName=component)
    except ClientError as exc:
        if _is_missing(exc):
            return
        raise
    _gone(
        lambda: sm.describe_inference_component(InferenceComponentName=component),
        budget_s=_wait_s(ctx, _TEARDOWN_WAIT_S),
        what="inference component",
    )


def _delete_endpoint(ctx, sm, endpoint: str) -> None:
    try:
        sm.delete_endpoint(EndpointName=endpoint)
    except ClientError as exc:
        if _is_missing(exc):
            return
        raise
    _gone(
        lambda: sm.describe_endpoint(EndpointName=endpoint),
        budget_s=_wait_s(ctx, _TEARDOWN_WAIT_S),
        what="endpoint",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

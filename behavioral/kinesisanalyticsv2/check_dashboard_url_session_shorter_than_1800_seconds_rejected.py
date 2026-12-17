"""dashboard-url-session-shorter-than-1800-seconds-rejected."""
from __future__ import annotations

import io
import json
import time
import urllib.parse
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dashboard-url-session-shorter-than-1800-seconds-rejected"
GROUP = "dashboard-url"
SERVICES = ["kinesisanalyticsv2"]

_FLINK = "FLINK-1_20"
_ENTRY = "stream_job.py"
_STREAM_JOB = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

tables = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
tables.execute_sql(
    "CREATE TABLE counter (k BIGINT) WITH ('connector' = 'datagen', 'rows-per-second' = '2')"
)
tables.execute_sql("CREATE TABLE sink_null (k BIGINT) WITH ('connector' = 'blackhole')")
tables.execute_sql("INSERT INTO sink_null SELECT k FROM counter")
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()`` in cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, ceiling: float) -> float:
    """A wait bounded by the check's remaining time, leaving room for teardown."""
    left = ctx.time_left()
    left = ceiling + 300.0 if left is None else left
    return max(30.0, min(ceiling, left - 300.0))


def _zip_job() -> bytes:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_ENTRY, _STREAM_JOB)
    return blob.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _state(kda, app: str) -> str:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"]


def _await_state(kda, app: str, target: str, transient: tuple[str, ...], budget_s: float) -> None:
    stop = time.monotonic() + budget_s
    while True:
        seen = _state(kda, app)
        if seen == target:
            return
        if seen not in transient:
            raise AssertionError(f"application turned {seen!r} on its way to {target!r}")
        if time.monotonic() >= stop:
            raise AssertionError(f"application still {seen!r}, not {target!r}, after {budget_s:.0f}s")
        time.sleep(2)


def _force_stop_then_delete(kda, app: str, budget_s: float = 480.0) -> None:
    """Stop without a snapshot, delete once READY, and poll until the application is gone."""
    stop = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        if detail["ApplicationStatus"] == "READY":
            kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])
            break
        if detail["ApplicationStatus"] == "RUNNING":
            kda.stop_application(ApplicationName=app, Force=True)
        if time.monotonic() >= stop:
            raise AssertionError(f"application still {detail['ApplicationStatus']!r} at its delete")
        time.sleep(2)
    while time.monotonic() < stop:
        try:
            _state(kda, app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {app!r} still describes after its delete")


def _launch(ctx, prefix: str) -> tuple[object, str, dict]:
    """Create a one-KPU streaming application from a job zip in its own bucket and run it."""
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name(f"sim2real-{prefix}-").lower()
    role = ctx.unique_name(f"sim2real-{prefix}-role-")
    app = ctx.unique_name(f"sim2real-{prefix}-app-")

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key="jobs/stream.zip", Body=_zip_job())

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="job-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/jobs/*"}]}))

    request = dict(
        ApplicationName=app, RuntimeEnvironment=_FLINK, ServiceExecutionRole=role_arn, Tags=tag,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContentType": "ZIPFILE",
                "CodeContent": {"S3ContentLocation": {
                    "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "jobs/stream.zip"}},
            },
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": _ENTRY}}]},
            "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False}},
            "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": True},
        },
    )
    # IAM makes a new role assumable a little after CreateRole returns.
    stop = time.monotonic() + 150.0
    for attempt in range(10):
        try:
            detail = kda.create_application(**request)["ApplicationDetail"]
            break
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"]:
                raise
            if time.monotonic() >= stop:
                raise
        time.sleep(min(1.5 * (attempt + 1), 8.0))
    else:
        raise AssertionError("the service never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: _force_stop_then_delete(kda, app),
                             "ResourceNotFoundException"))

    kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    _await_state(kda, app, "RUNNING", ("STARTING",), _budget(ctx, 900.0))
    return kda, app, detail


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` draws; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {answer!r}")


def _dashboard_url(answer: dict) -> urllib.parse.ParseResult:
    url = answer["AuthorizedUrl"]
    parsed = urllib.parse.urlparse(url)
    assert parsed.scheme == "https" and parsed.hostname, f"AuthorizedUrl is not an https URL: {url!r}"
    return parsed


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RUNNING Flink app's dashboard URL is issued for session lengths of 1800 s to 43200 s;
    one second under the minimum is refused, and the application keeps running.
    """
    kda, app, _ = _launch(ctx, "dash-url")
    # The range check is the service's: the SDK would refuse 1799 before sending it.
    unchecked = ctx.client("kinesisanalyticsv2", config=Config(parameter_validation=False))

    shortest = kda.create_application_presigned_url(
        ApplicationName=app, UrlType="FLINK_DASHBOARD_URL", SessionExpirationDurationInSeconds=1800)
    _dashboard_url(shortest)
    longest = kda.create_application_presigned_url(
        ApplicationName=app, UrlType="FLINK_DASHBOARD_URL", SessionExpirationDurationInSeconds=43200)
    _dashboard_url(longest)

    got = _refusal(lambda: unchecked.create_application_presigned_url(
        ApplicationName=app, UrlType="FLINK_DASHBOARD_URL", SessionExpirationDurationInSeconds=1799))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '1799' at 'sessionExpirationDurationInSeconds' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1800",
    ), f"a 1799 s session answered {got!r}"
    assert _state(kda, app) == "RUNNING", "the application left RUNNING after the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

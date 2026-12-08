"""tracking-app-listed-until-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'tracking-app-listed-until-deleted'
GROUP = 'lifecycle'
SERVICES = ['sagemaker']

_POLICY_NAME = 'artifact-store-access'
_VERSION = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+$')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _listed(sm, arn: str):
    """The ListMlflowApps summary for ``arn`` across every page, or None."""
    kwargs = {"MaxResults": 100}
    while True:
        page = sm.list_mlflow_apps(**kwargs)
        for summary in page.get("Summaries", []):
            if summary["Arn"] == arn:
                return summary
        token = page.get("NextToken")
        if not token:
            return None
        kwargs["NextToken"] = token


def _status(sm, arn: str):
    """The app's Status, or None once DescribeMlflowApp answers ResourceNotFound."""
    try:
        return sm.describe_mlflow_app(Arn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFound":
            return None
        raise


def _wait_deleted(ctx, sm, arn: str, floor_s: float) -> list:
    """Poll DescribeMlflowApp until the app is Deleted or not found; returns the statuses seen."""
    deadline = time.monotonic() + max(floor_s, _left(ctx, 1500.0) - 120.0)
    seen = []
    delay = 2.0
    while True:
        status = _status(sm, arn)
        if not seen or seen[-1] != status:
            seen.append(status)
        if status in (None, "Deleted"):
            return seen
        if status == "DeleteFailed":
            raise AssertionError(f"the app reached DeleteFailed; statuses seen {seen!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the app was still described after its delete: {seen!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _delete_app(ctx, sm, arn: str) -> None:
    # A Deleted app refuses another delete, so delete only one that is still live.
    if _status(sm, arn) not in (None, "Deleted", "Deleting"):
        sm.delete_mlflow_app(Arn=arn)
    _wait_deleted(ctx, sm, arn, 600.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A created tracking app is listed with the values DescribeMlflowApp reports, and after
    DeleteMlflowApp returns its ARN the app reaches Deleted and no later listing shows it live.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-trk-")
    kw = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-trk-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-behav-trk-")
    store = f"s3://{bucket}/store/"
    request = {
        "Name": name, "ArtifactStoreUri": store, "RoleArn": role_arn,
        "AccountDefaultStatus": "DISABLED",
        "ModelRegistrationMode": "AutoModelRegistrationDisabled",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    arn = None
    for attempt in range(8):
        # A role IAM has just created may not yet be assumable by SageMaker.
        try:
            arn = sm.create_mlflow_app(**request)["Arn"]
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "ValidationException"
                    or "assume" not in message.lower() or attempt == 7):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda a=arn: _delete_app(ctx, sm, a))
    pattern = rf"^arn:aws[a-z-]*:sagemaker:{re.escape(ctx.region)}:{ctx.account}:mlflow-app/.+$"
    assert re.match(pattern, arn), f"CreateMlflowApp returned an ARN of unexpected shape: {arn!r}"

    deadline = time.monotonic() + max(300.0, _left(ctx, 1500.0) - 900.0)
    delay = 2.0
    while True:
        desc = sm.describe_mlflow_app(Arn=arn)
        if desc["Status"] != "Creating":
            break
        assert time.monotonic() < deadline, f"the app stayed {desc['Status']!r} past its wait"
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    assert desc["Status"] == "Created", f"the app settled in {desc['Status']!r}, not 'Created'"
    got = {k: desc.get(k) for k in ("Arn", "Name", "ArtifactStoreUri", "RoleArn",
                                    "ModelRegistrationMode")}
    want = {"Arn": arn, "Name": name, "ArtifactStoreUri": store, "RoleArn": role_arn,
            "ModelRegistrationMode": "AutoModelRegistrationDisabled"}
    assert got == want, f"DescribeMlflowApp returned {got!r}, expected {want!r}"
    version = desc.get("MlflowVersion")
    assert isinstance(version, str) and _VERSION.match(version), (
        f"MlflowVersion is not a dotted version: {version!r}")

    summary = _listed(sm, arn)
    assert summary is not None, "ListMlflowApps does not list the app it just described"
    listed = {k: summary.get(k) for k in ("Name", "Status", "MlflowVersion")}
    assert listed == {"Name": name, "Status": "Created", "MlflowVersion": version}, (
        f"the listed summary {listed!r} disagrees with DescribeMlflowApp")

    deleted = sm.delete_mlflow_app(Arn=arn)
    assert deleted.get("Arn") == arn, f"DeleteMlflowApp returned {deleted.get('Arn')!r}"
    seen = _wait_deleted(ctx, sm, arn, 300.0)
    assert seen[-1] == "Deleted", f"after DeleteMlflowApp the app went through {seen!r}"
    for _ in range(3):
        after = _listed(sm, arn)
        assert after is None or after.get("Status") == "Deleted", (
            f"a deleted app is listed again as {after.get('Status')!r}")
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

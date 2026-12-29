"""update-image-replay-with-same-client-token-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-image-replay-with-same-client-token-rejected"
GROUP = "idempotency"
SERVICES = ["lambda-microvms"]

# AWS-published Amazon Linux 2023 image index, pinned by digest (amd64 and arm64).
_BASE = "public.ecr.aws/amazonlinux/amazonlinux@sha256:fac8d9a44a3e7aa9bdff0457e32af541b2b317fe9673bf6cca3f0fc61f4670db"
_SETTLED = {"CREATED", "CREATE_FAILED", "UPDATED", "UPDATE_FAILED"}


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(cap, left - 120.0))


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _artifact_zip(marker: str) -> bytes:
    """A zip holding a Dockerfile that copies one check-written file onto the pinned base."""
    dockerfile = (
        f"FROM {_BASE}\n"
        "COPY revision.txt /opt/revision.txt\n"
        'CMD ["/bin/sh", "-c", "while :; do sleep 60; done"]\n'
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Dockerfile", dockerfile)
        zf.writestr("revision.txt", marker + "\n")
    return out.getvalue()


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for obj in listing.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    _ignore_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _drop_role(iam, role: str) -> None:
    _ignore_missing(lambda: iam.delete_role_policy(RoleName=role, PolicyName="artifact-read"), "NoSuchEntity")()
    _ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_image(mvm, image_arn: str) -> None:
    """Wait for any build to settle, delete the image, then wait until it reads as gone."""
    deadline = time.monotonic() + 900.0
    while time.monotonic() < deadline:
        try:
            state = mvm.get_microvm_image(imageIdentifier=image_arn)["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state in _SETTLED or state in ("DELETING", "DELETED"):
            break
        time.sleep(2.0)
    _ignore_missing(lambda: mvm.delete_microvm_image(imageIdentifier=image_arn), "ResourceNotFoundException")()
    while time.monotonic() < deadline:
        try:
            state = mvm.get_microvm_image(imageIdentifier=image_arn)["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        time.sleep(2.0)
    raise AssertionError("image still present 900 s after its delete")


def _reap_build_logs(logs, group: str) -> None:
    """Delete the image's build log group until three reads in a row find it absent."""
    deadline = time.monotonic() + 120.0
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            clean = 0
            _ignore_missing(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"build log group still reappearing after 120 s ({clean} clean reads)")
            time.sleep(2.0)


def _image_state(ctx, mvm, image_arn: str, done: set) -> dict:
    deadline = time.monotonic() + _left(ctx, 900.0)
    while True:
        img = mvm.get_microvm_image(imageIdentifier=image_arn)
        if img["state"] in done:
            return img
        if time.monotonic() > deadline:
            raise AssertionError(f"image never reached {sorted(done)!r}; last state {img['state']!r}")
        time.sleep(2.0)


def _version_state(ctx, mvm, image_arn: str, version: str) -> dict:
    deadline = time.monotonic() + _left(ctx, 900.0)
    while True:
        ver = mvm.get_microvm_image_version(imageIdentifier=image_arn, imageVersion=version)
        if ver["state"] in ("SUCCESSFUL", "FAILED"):
            return ver
        if time.monotonic() > deadline:
            raise AssertionError(f"version {version!r} never finished; last state {ver['state']!r}")
        time.sleep(2.0)


def _image_on_version(ctx, mvm, image_arn: str, version: str) -> dict:
    """The image once it has settled with ``version`` as its latest active version."""
    deadline = time.monotonic() + _left(ctx, 300.0)
    while True:
        img = mvm.get_microvm_image(imageIdentifier=image_arn)
        if img["state"] in _SETTLED and img.get("latestActiveImageVersion") == version:
            return img
        if time.monotonic() > deadline:
            raise AssertionError(
                f"image never settled on version {version!r}; last state {img['state']!r}, "
                f"latestActiveImageVersion {img.get('latestActiveImageVersion')!r}"
            )
        time.sleep(2.0)


def _all_versions(mvm, image_arn: str) -> list:
    found, token = [], None
    while True:
        page = mvm.list_microvm_image_versions(
            imageIdentifier=image_arn, **({"nextToken": token} if token else {})
        )
        found.extend(v["imageVersion"] for v in page["items"])
        token = page.get("nextToken")
        if not token:
            return found


def _refusal(call) -> tuple:
    """(code, message) of the refusal ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _managed_base(mvm) -> str:
    arns, token = [], None
    while True:
        page = mvm.list_managed_microvm_images(**({"nextToken": token} if token else {}))
        arns.extend(i["imageArn"] for i in page["items"])
        token = page.get("nextToken")
        if not token:
            break
    assert arns, "ListManagedMicrovmImages returned no managed base image"
    return sorted(arns)[0]


def _create_with_new_role(mvm, **request) -> dict:
    """CreateMicrovmImage, retried while a role created moments ago is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return mvm.create_microvm_image(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second UpdateMicrovmImage reusing a client token is refused with ValidationException
    "The provided clientToken was used with different request parameters." even when its
    parameters are identical, and adds no version; the same request with a fresh token builds one.

    Reference: https://docs.aws.amazon.com/lambda/latest/microvm-api/API_UpdateMicrovmImage.html
    """
    mvm = ctx.client("lambda-microvms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-mvmidem-").lower().replace("_", "-")[:63]
    if ctx.region != "us-east-1":
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    else:
        s3.create_bucket(Bucket=bucket)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="first.zip", Body=_artifact_zip("first"))
    s3.put_object(Bucket=bucket, Key="second.zip", Body=_artifact_zip("second"))

    role = ctx.unique_name("sim2real-mvmidem-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    iam.put_role_policy(RoleName=role, PolicyName="artifact-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": "arn:aws:logs:*:*:*"},
        ],
    }))
    # IAM exposes no readiness signal for a new role; the create below also retries on denial.
    time.sleep(10)  # fixed-wait: IAM propagation of the new build role

    base = _managed_base(mvm)
    name = ctx.unique_name("sim2real-mvmidem-").replace("_", "-")[:64]
    # Builds write to this group; registered first so it is reaped after the image is gone.
    ctx.on_cleanup(lambda g=f"/aws/lambda-microvms/{name}": _reap_build_logs(logs, g))
    created = _create_with_new_role(
        mvm, name=name, baseImageArn=base, buildRoleArn=role_arn,
        codeArtifact={"uri": f"s3://{bucket}/first.zip"}, tags={"sim2real": CHECK},
    )
    image_arn = created["imageArn"]
    ctx.on_cleanup(lambda a=image_arn: _drop_image(mvm, a))
    first_version = created["imageVersion"]

    ready = _image_state(ctx, mvm, image_arn, _SETTLED)
    assert ready["state"] == "CREATED", f"the initial build ended {ready['state']!r}, expected 'CREATED'"

    token = ctx.unique_name("upd-")[:128]
    request = {
        "imageIdentifier": image_arn, "baseImageArn": base, "buildRoleArn": role_arn,
        "codeArtifact": {"uri": f"s3://{bucket}/second.zip"}, "description": "second revision",
        "clientToken": token,
    }
    original = mvm.update_microvm_image(**request)
    new_version = original["imageVersion"]
    assert new_version != first_version, (
        f"UpdateMicrovmImage returned version {new_version!r}, the same as the image's first version"
    )

    refused = _refusal(lambda: mvm.update_microvm_image(**request))
    assert refused == (
        "ValidationException", "The provided clientToken was used with different request parameters."
    ), f"replaying the update with its client token answered {refused!r}"

    second = _version_state(ctx, mvm, image_arn, new_version)
    assert second["state"] == "SUCCESSFUL", f"version {new_version!r} ended {second['state']!r}"
    done = _image_on_version(ctx, mvm, image_arn, new_version)
    assert done["state"] == "UPDATED", f"the update ended {done['state']!r}, expected 'UPDATED'"
    versions = _all_versions(mvm, image_arn)
    assert sorted(versions) == sorted([first_version, new_version]), (
        f"ListMicrovmImageVersions returned {versions!r} after the refused replay, "
        f"expected only {first_version!r} and {new_version!r}"
    )

    fresh = dict(request, clientToken=ctx.unique_name("upd2-")[:128])
    accepted = mvm.update_microvm_image(**fresh)
    third_version = accepted["imageVersion"]
    assert third_version not in (first_version, new_version), (
        f"the update with a fresh token returned version {third_version!r}, which already existed"
    )
    built = _version_state(ctx, mvm, image_arn, third_version)
    assert built["state"] == "SUCCESSFUL", f"version {third_version!r} ended {built['state']!r}"
    final = _image_on_version(ctx, mvm, image_arn, third_version)
    assert final["state"] == "UPDATED", f"the fresh-token update ended {final['state']!r}"
    after = _all_versions(mvm, image_arn)
    assert sorted(after) == sorted([first_version, new_version, third_version]), (
        f"ListMicrovmImageVersions returned {after!r}, expected the three versions this image built"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

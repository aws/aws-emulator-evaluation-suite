"""notification-to-a-lambda-whose-permission-names-another-account-rejected-invalid-argument."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = (
    "notification-to-a-lambda-whose-permission-names-another-account-rejected-invalid-argument"
)
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_PERMISSION_EFFECTIVE_DEADLINE_S = 600
_ROLE_ASSUMABLE_DEADLINE_S = 600
_STUB = "exports.handler = async () => { return; };\n"


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketNotificationConfiguration naming a Lambda whose only invoke permission is scoped by
    SourceArn to THIS bucket but by SourceAccount to a DIFFERENT account is rejected InvalidArgument
    exactly as if no permission existed at all; a second statement scoped to this account succeeds.
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    account = ctx.client("sts").get_caller_identity()["Account"]
    other_account = "111122223333"

    bucket = _bucket(ctx, s3)
    fn, arn = _function(ctx, lam)
    configuration = {"LambdaFunctionConfigurations": [
        {"Id": "sim2real-cfg-jpg", "LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".jpg"}]}}}]}

    # Full setup: the function exists, is Active, and the bucket has no configuration yet.
    assert lam.get_function_configuration(FunctionName=fn)["State"] == "Active", (
        f"the destination function must be Active before the claim is about its POLICY; got "
        f"{lam.get_function_configuration(FunctionName=fn)['State']!r}"
    )
    assert _config_ids(s3, bucket) == [], (
        f"the bucket must start with no notification configuration; got {_config_ids(s3, bucket)!r}"
    )

    # Break exactly one thing: the function's only invoke grant names THIS bucket's own ARN as its
    # SourceArn, but a DIFFERENT account as its SourceAccount.
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke-wrong-account",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=other_account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke-wrong-account"))

    code, message = _error(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=configuration))
    assert (code, message) == (
        "InvalidArgument", "Unable to validate the following destination configurations"
    ), (
        f"a grant scoped by SourceArn to this bucket but by SourceAccount to a different account "
        f"must not satisfy destination validation, the same as if the function held no grant at "
        f"all; got {(code, message)!r}"
    )

    # The effect is ABSENT: nothing was stored, not even partially.
    stored = s3.get_bucket_notification_configuration(Bucket=bucket)
    assert "LambdaFunctionConfigurations" not in stored, (
        f"the rejected request must store nothing, so the key stays absent rather than becoming an "
        f"empty list; got {sorted(k for k in stored if k != 'ResponseMetadata')!r}"
    )

    # Repair with a SECOND statement scoped to THIS account, leaving the wrong-account one in
    # place — proving the rejection above was about the account condition, not about the function
    # holding no policy at all or about the SourceArn.
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke"))
    _put_with_retry(s3, bucket, configuration)
    assert _config_ids(s3, bucket) == ["sim2real-cfg-jpg"], (
        f"once a statement scoped to this account exists the identical request must install the "
        f"configuration; got {_config_ids(s3, bucket)!r}"
    )


def _error(fn) -> tuple[str, str]:
    """``(Error.Code, Error.Message)`` of the ClientError ``fn()`` raises; raises if it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _config_ids(s3, bucket: str) -> list[str]:
    got = s3.get_bucket_notification_configuration(Bucket=bucket)
    return sorted(c["Id"] for c in got.get("LambdaFunctionConfigurations") or [])


def _put_with_retry(s3, bucket: str, configuration: dict) -> None:
    """The bounded retry a freshly added lambda permission needs.

    IAM exposes no condition to poll for a resource policy becoming effective, so the retry at FIRST
    USE is the correct place for the wait.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _PERMISSION_EFFECTIVE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            s3.put_bucket_notification_configuration(Bucket=bucket,
                                                    NotificationConfiguration=configuration)
            return
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidArgument":
                raise
            time.sleep(5)
    raise AssertionError(
        f"S3 never accepted the repaired configuration for {bucket!r} within "
        f"{_PERMISSION_EFFECTIVE_DEADLINE_S}s; last error code was {last!r}"
    )


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one region CreateBucket refuses a LocationConstraint for.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": "reference-architectures"}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _zipped(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.js", date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _function(ctx, lam) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-rekrole-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=role))
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-scn-rekfn-")
    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            cfg = lam.create_function(FunctionName=fn, Runtime="nodejs22.x", Role=arn,
                                      Handler="index.handler", Code={"ZipFile": _zipped(_STUB)},
                                      Timeout=60, Tags={"sim2real": "reference-architectures"})
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValueException":
                raise
            time.sleep(5)
    else:
        raise AssertionError(
            f"Lambda never accepted the freshly created role within "
            f"{_ROLE_ASSUMABLE_DEADLINE_S}s; last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _drop_function(ctx, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 180})
    return fn, cfg["FunctionArn"]


def _drop_function(ctx, fn: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove(ctx, fn: str, sid: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").remove_permission(FunctionName=fn, StatementId=sid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

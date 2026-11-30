"""two-rules-with-the-same-suffix-for-one-event-rejected-as-ambiguous."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "two-rules-with-the-same-suffix-for-one-event-rejected-as-ambiguous"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_PERMISSION_EFFECTIVE_DEADLINE_S = 600
_ROLE_ASSUMABLE_DEADLINE_S = 600
_STUB = "exports.handler = async () => { return; };\n"

_DISTINCT = (".jpg", ".jpeg", ".png")


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Three configurations with DISTINCT suffixes for one event type are accepted, but two carrying
    the SAME suffix for that event are rejected InvalidArgument as ambiguous, and the accepted set
    survives the rejected request untouched because the operation is a full replace.
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = _bucket(ctx, s3)
    fn, arn = _function(ctx, lam)
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: _remove(ctx, fn, "sim2real-s3-invoke"))

    # Full setup, and the POSITIVE CONTROL first: three distinct suffixes for the same event type are
    # legal. Doing this before the negative also drains the permission-propagation wait, so the
    # rejection below cannot be an InvalidArgument for the destination reason instead of the rule.
    accepted = {"LambdaFunctionConfigurations": [
        {"Id": f"sim2real-cfg-{sfx.lstrip('.')}", "LambdaFunctionArn": arn,
         "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": sfx}]}}}
        for sfx in _DISTINCT]}
    _put_with_retry(s3, bucket, accepted)
    installed = _configs(s3, bucket)
    assert sorted(installed) == ["sim2real-cfg-jpeg", "sim2real-cfg-jpg", "sim2real-cfg-png"], (
        f"three distinct suffixes for one event type must be accepted; the bucket holds "
        f"{sorted(installed)!r}"
    )

    # Break exactly one thing: make two rules share a suffix for the same event type.
    ambiguous = {"LambdaFunctionConfigurations": [
        {"Id": "sim2real-cfg-a", "LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".jpg"}]}}},
        {"Id": "sim2real-cfg-b", "LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".jpg"}]}}}]}
    code, message = _error(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=ambiguous))
    assert code == "InvalidArgument", (
        f"two rules sharing a suffix for one event type are rejected InvalidArgument; got {code!r}"
    )
    expected_message = (
        "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
        "prefixes are overlapping for the same event type."
    )
    assert message == expected_message, (
        f"expected the message {expected_message!r}, got {message!r}"
    )

    # The effect is ABSENT: PutBucketNotificationConfiguration is a FULL REPLACE, so a request that
    # was accepted would have wiped the three-config set. It is still there, so nothing was applied.
    survived = _configs(s3, bucket)
    assert sorted(survived) == sorted(installed), (
        f"the rejected replacement must leave the installed configurations untouched — since the "
        f"operation is a full replace, their survival is the effect-absent proof; got "
        f"{sorted(survived)!r}"
    )
    assert all(survived[i]["Filter"]["Key"]["FilterRules"][0]["Value"] in _DISTINCT
               for i in survived), (
        f"and each surviving rule still carries its own distinct suffix; got "
        f"{[(i, survived[i]['Filter']) for i in sorted(survived)]!r}"
    )

    # Repair the one broken thing — give the second rule its own suffix — and the SAME two-rule shape
    # is accepted, which proves two rules per event type were never the problem.
    repaired = {"LambdaFunctionConfigurations": [
        {"Id": "sim2real-cfg-a", "LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".jpg"}]}}},
        {"Id": "sim2real-cfg-b", "LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".png"}]}}}]}
    _put_with_retry(s3, bucket, repaired)
    assert sorted(_configs(s3, bucket)) == ["sim2real-cfg-a", "sim2real-cfg-b"], (
        f"with distinct suffixes the two-rule request is accepted and REPLACES the previous three; "
        f"got {sorted(_configs(s3, bucket))!r}"
    )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """The botocore (code, message) fn() raises; raises itself on an unexpected success."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _configs(s3, bucket: str) -> dict[str, dict]:
    got = s3.get_bucket_notification_configuration(Bucket=bucket)
    return {c["Id"]: c for c in got.get("LambdaFunctionConfigurations") or []}


def _put_with_retry(s3, bucket: str, configuration: dict) -> None:
    """The bounded InvalidArgument retry a freshly added lambda permission needs — measured, the first
    put after AddPermission failed and an identical later one succeeded."""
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
        f"S3 never accepted the configuration for {bucket!r} within "
        f"{_PERMISSION_EFFECTIVE_DEADLINE_S}s; last error code was {last!r}"
    )


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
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
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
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

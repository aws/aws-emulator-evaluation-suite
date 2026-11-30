"""three-suffix-filtered-lambda-notification-configs-round-trip."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "three-suffix-filtered-lambda-notification-configs-round-trip"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_SUFFIXES = (".jpg", ".jpeg", ".png")

#: A fresh AddPermission is not immediately effective for S3's destination validation — measured, the
#: first PutBucketNotificationConfiguration after it failed InvalidArgument and a later identical one
#: succeeded. Declared above 300 s so `behavioral_validate._suite_has_slow_checks` lifts the suite's
#: wrapper, which is the only supported lever; there is no slow-check flag.
_DESTINATION_VALID_DEADLINE_S = 600

#: A destination-only stub: this check grades S3's notification configuration, not the handler.
_STUB = "exports.handler = async () => { return; };\n"


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Three suffix-filtered ObjectCreated configurations for one Lambda function round-trip their
    ids in declaration order, the filter-rule NAME normalises to 'Suffix', and the topic, queue and
    EventBridge keys nobody declared stay absent rather than present-and-empty.
    """
    s3 = ctx.client("s3")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = _bucket(ctx, s3)
    fn, arn = _function(ctx, _STUB)
    _allow_s3_invoke(ctx, ctx.client("lambda"), fn, bucket, account)

    declared = [{"Id": f"sim2real-cfg-{sfx.lstrip('.')}", "LambdaFunctionArn": arn,
                 "Events": ["s3:ObjectCreated:*"],
                 "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": sfx}]}}}
                for sfx in _SUFFIXES]
    _put_notification(s3, bucket, {"LambdaFunctionConfigurations": declared})

    got = s3.get_bucket_notification_configuration(Bucket=bucket)
    configs = got.get("LambdaFunctionConfigurations") or []
    # Cardinality FIRST: an empty list would make every per-config assertion below vacuous.
    assert len(configs) == 3, (
        f"three declared configurations must survive as three; "
        f"GetBucketNotificationConfiguration returned {configs!r}"
    )
    assert [c["Id"] for c in configs] == [d["Id"] for d in declared], (
        f"the three configurations must round-trip in the order they were declared, not merely as "
        f"the same set; declared {[d['Id'] for d in declared]!r}, got {[c['Id'] for c in configs]!r}"
    )
    assert {c["LambdaFunctionArn"] for c in configs} == {arn}, (
        f"all three configurations target the one function {arn!r}; got "
        f"{sorted({c['LambdaFunctionArn'] for c in configs})!r}"
    )
    assert all(c["Events"] == ["s3:ObjectCreated:*"] for c in configs), (
        f"each configuration keeps the single wildcard ObjectCreated event; got "
        f"{[c['Events'] for c in configs]!r}"
    )

    by_suffix = {}
    for c in configs:
        rules = c["Filter"]["Key"]["FilterRules"]
        assert len(rules) == 1, (
            f"config {c['Id']!r} declared one filter rule; the nested list must stay a one-element "
            f"list of maps, got {rules!r}"
        )
        assert rules[0]["Name"] == "Suffix", (
            f"S3 normalises the filter-rule name to the capitalised 'Suffix' whatever case the "
            f"caller sent; config {c['Id']!r} reports {rules[0]['Name']!r}"
        )
        by_suffix[rules[0]["Value"]] = c["Id"]
    assert sorted(by_suffix) == sorted(_SUFFIXES), (
        f"the three declared suffixes must survive exactly; got {sorted(by_suffix)!r}"
    )

    # An omission stays an omission: nothing declared a topic or a queue destination, so those keys
    # must be ABSENT rather than present-and-empty.
    assert "TopicConfigurations" not in got, (
        f"no topic destination was declared, so the key must be absent; the response carries "
        f"{sorted(k for k in got if k != 'ResponseMetadata')!r}"
    )
    assert "QueueConfigurations" not in got, (
        f"no queue destination was declared, so the key must be absent; the response carries "
        f"{sorted(k for k in got if k != 'ResponseMetadata')!r}"
    )
    assert "EventBridgeConfiguration" not in got, (
        f"EventBridge was not enabled, so the key must be absent; the response carries "
        f"{sorted(k for k in got if k != 'ResponseMetadata')!r}"
    )

    # An Id the caller omits is MINTED by the service, not left empty.
    _put_notification(s3, bucket, {"LambdaFunctionConfigurations": [
        {"LambdaFunctionArn": arn, "Events": ["s3:ObjectCreated:*"],
         "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".jpg"}]}}}]})
    minted = s3.get_bucket_notification_configuration(Bucket=bucket)["LambdaFunctionConfigurations"]
    assert len(minted) == 1, f"the replacement declared one configuration; got {minted!r}"
    assert minted[0].get("Id"), (
        f"an omitted Id is minted by S3, never returned empty or absent; got {minted[0]!r}"
    )
    assert minted[0]["Id"] not in {c["Id"] for c in declared}, (
        f"the minted id must not collide with a caller-supplied one; got {minted[0]['Id']!r}"
    )


# ===== helpers =====
def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming itself,
    # so it is the one region that must omit it.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every object VERSION and delete marker, then the bucket itself."""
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
    """The handler source as a deterministic single-entry zip, built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.js", date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _function(ctx, src: str) -> tuple[str, str]:
    """A nodejs22.x function with an execution role, and the bounded retry both need.

    `create_function` right after `create_role` fails InvalidParameterValueException ("the role
    defined for the function cannot be assumed by Lambda") because a fresh role is not immediately
    assumable. IAM exposes no condition to poll, so the bounded retry at first use is what makes this
    correct; CloudFormation hides the same wait, and a carve inherits none of it.
    """
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-rekrole-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=role))
    iam.put_role_policy(RoleName=role, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
            "rekognition:DetectLabels", "dynamodb:PutItem", "s3:GetObject"]}]}))
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role_policy(RoleName=role, PolicyName="inline"))
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-scn-rekfn-")
    deadline = time.monotonic() + _DESTINATION_VALID_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            cfg = lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=arn, Handler="index.handler",
                Code={"ZipFile": _zipped(src)}, Timeout=60,
                Tags={"sim2real": "reference-architectures"})
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValueException":
                raise
            time.sleep(5)
    else:
        raise AssertionError(
            f"Lambda never accepted the freshly created role within "
            f"{_DESTINATION_VALID_DEADLINE_S}s; last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _drop_function(ctx, fn))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn, cfg["FunctionArn"]


def _drop_function(ctx, fn: str) -> None:
    """The function and the log group Lambda creates for it on first invocation."""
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


def _allow_s3_invoke(ctx, lam, fn: str, bucket: str, account: str) -> None:
    lam.add_permission(FunctionName=fn, StatementId="sim2real-s3-invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}", SourceAccount=account)
    ctx.on_cleanup(lambda: ctx.client("lambda").remove_permission(
        FunctionName=fn, StatementId="sim2real-s3-invoke"))


def _put_notification(s3, bucket: str, configuration: dict) -> None:
    """PutBucketNotificationConfiguration with the bounded InvalidArgument retry.

    S3 validates every destination by test-invoking it, and a freshly added lambda permission is not
    immediately effective — measured, the first attempt failed InvalidArgument ("Unable to validate
    the following destination configurations") and an identical later one succeeded. Retrying the
    call at FIRST USE of the permission is the correct place for the wait.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _DESTINATION_VALID_DEADLINE_S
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
        f"S3 never accepted the notification configuration for {bucket!r} within "
        f"{_DESTINATION_VALID_DEADLINE_S}s; last error code was {last!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

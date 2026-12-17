"""access-log-stream-without-the-amazon-apigateway-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-stream-without-the-amazon-apigateway-prefix-rejected"
GROUP = "access-logging"
SERVICES = ["apigateway", "firehose", "s3"]

_STAGE = "logged"
_FORMAT = "$context.requestId $context.status"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paced(fn, **kwargs):
    """Call ``fn`` and wait out API Gateway's request pacing, at most eight tries."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 150.0))


def _status(firehose, name: str) -> str:
    try:
        return firehose.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _await_status(ctx, firehose, name: str, wanted: tuple[str, ...], budget_s: float) -> str:
    deadline = time.monotonic() + _budget(ctx, budget_s)
    while True:
        status = _status(firehose, name)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name} still {status!r}, waiting for {wanted!r}")
        time.sleep(2.0)


def _drop_stream(ctx, firehose, name: str) -> None:
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    _await_status(ctx, firehose, name, ("GONE",), 240)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _open_stream(ctx, firehose, name: str, destination: dict) -> str:
    for attempt in range(10):
        try:
            arn = firehose.create_delivery_stream(
                DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
                Tags=[{"Key": "sim2real", "Value": CHECK}])["DeliveryStreamARN"]
            break
        except ClientError as exc:
            # The writer role's trust is not yet visible to Firehose; retry, bounded.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _drop_stream(ctx, firehose, name),
                             "ResourceNotFoundException"))
    return arn


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stage refuses an access-log destination naming a live Firehose stream whose name lacks
    the amazon-apigateway- prefix, leaving the stage unlogged, and accepts a prefixed twin stream.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-logging-to-kinesis.html
    """
    try:
        _body(ctx)
    finally:
        # Deleting delivery streams takes longer than the post-check cleanup allows.
        ctx.run_cleanups()


def _body(ctx) -> None:
    apigw = ctx.client("apigateway")
    firehose = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-alogneg-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    role = ctx.unique_name("sim2real-xsvc-fhneg-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-own-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
             "Resource": bucket_arn},
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
             "Resource": f"{bucket_arn}/*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="write-own-bucket"),
                             "NoSuchEntity"))

    destination = {"RoleARN": role_arn, "BucketARN": bucket_arn, "Prefix": "alog/",
                   "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 60}}
    bare = ctx.unique_name("sim2real-xsvc-bare-")
    bare_arn = _open_stream(ctx, firehose, bare, destination)
    prefixed = "amazon-apigateway-" + ctx.unique_name("sim2real-")
    prefixed_arn = _open_stream(ctx, firehose, prefixed, destination)
    for name in (bare, prefixed):
        state = _await_status(ctx, firehose, name, ("ACTIVE", "CREATING_FAILED"), 300)
        assert state == "ACTIVE", f"delivery stream {name} ended {state!r}"

    api = _paced(apigw.create_rest_api, name=ctx.unique_name("sim2real-xsvc-alogneg-"),
                 tags={"sim2real": CHECK}, endpointConfiguration={"types": ["REGIONAL"]})
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: _paced(apigw.delete_rest_api, restApiId=api_id),
                             "NotFoundException"))
    _paced(apigw.put_method, restApiId=api_id, resourceId=api["rootResourceId"],
           httpMethod="GET", authorizationType="AWS_IAM")
    _paced(apigw.put_integration, restApiId=api_id, resourceId=api["rootResourceId"],
           httpMethod="GET", type="MOCK",
           requestTemplates={"application/json": '{"statusCode": 200}'})
    _paced(apigw.create_deployment, restApiId=api_id, stageName=_STAGE)

    def point_at(arn: str):
        return lambda: _paced(apigw.update_stage, restApiId=api_id, stageName=_STAGE,
                              patchOperations=[
                                  {"op": "replace", "path": "/accessLogSettings/destinationArn",
                                   "value": arn},
                                  {"op": "replace", "path": "/accessLogSettings/format",
                                   "value": _FORMAT}])

    got = _refused(point_at(bare_arn))
    code, message = got
    assert code == "BadRequestException", (
        f"an access-log destination without the prefix was refused with {got!r}")
    # The stable rule text, then the refused stream's own resource name.
    assert message.startswith("Kinesis Firehose delivery stream name must begin with the characters "
                              "'amazon-apigateway-': "), (
        f"the refusal does not state the required stream-name prefix: {message!r}")
    assert message.endswith(f"'deliverystream/{bare}'"), (
        "the refusal does not name the unprefixed stream by its resource name")
    staged = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert "accessLogSettings" not in staged, (
        f"the refused update still left access-log settings {staged.get('accessLogSettings')!r}")

    point_at(prefixed_arn)()
    logged = apigw.get_stage(restApiId=api_id, stageName=_STAGE)["accessLogSettings"]
    assert (logged["destinationArn"], logged["format"]) == (prefixed_arn, _FORMAT), (
        "the prefixed stream was not read back as the stage's access-log destination and format")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

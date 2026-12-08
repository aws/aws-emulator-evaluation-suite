"""firehose-putrecord-integration-delivers-the-body-and-a-record-without-data-is-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firehose-putrecord-integration-delivers-the-body-and-a-record-without-data-is-rejected"
GROUP = "aws-integrations"
SERVICES = ["apigateway", "firehose", "s3"]

_TARGET = "'Firehose_20150804.PutRecord'"
_JSON11 = "'application/x-amz-json-1.1'"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
    for attempt in range(7):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 6:
                raise
            time.sleep(2 * 2**attempt)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_stream(firehose, name: str) -> None:
    """Delete the stream and wait until it is gone, so its role and bucket outlive it."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 300
    while True:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delivery stream {name} still present 300 s after its delete")
        time.sleep(2.0)


def _role(ctx, iam, service: str, statements: list[dict]) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-behav-fh-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return name, arn


def _objects(s3, bucket: str) -> list[bytes]:
    bodies = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            bodies.append(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
    return bodies


def _method(ag, region: str, api_id: str, resource_id: str, role_arn: str, template: str) -> None:
    common = {"restApiId": api_id, "resourceId": resource_id, "httpMethod": "POST"}
    ag.put_method(authorizationType="NONE", **common)
    ag.put_integration(
        type="AWS", integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:firehose:action/PutRecord",
        credentials=role_arn, passthroughBehavior="NEVER",
        requestParameters={"integration.request.header.X-Amz-Target": _TARGET,
                           "integration.request.header.Content-Type": _JSON11},
        requestTemplates={"application/json": template}, **common,
    )
    for status, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(statusCode=status, **common)
        ag.put_integration_response(statusCode=status, selectionPattern=pattern, **common)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A REST method proxying Firehose PutRecord delivers the request body byte for byte to the
    stream's S3 bucket, and a twin method whose record carries no Data is refused with 400.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-request-basic-setup.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    firehose = ctx.client("firehose")
    ag = ctx.client("apigateway")

    bucket = ctx.unique_name("sim2real-behav-fh-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "fh"}]})
    _, delivery_role = _role(ctx, iam, "firehose.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
                   "s3:AbortMultipartUpload"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }])

    stream = ctx.unique_name("sim2real-behav-fh-")
    ctx.on_cleanup(lambda: _delete_stream(firehose, stream))
    for attempt in range(10):  # Firehose refuses a role it cannot assume yet
        try:
            firehose.create_delivery_stream(
                DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": delivery_role, "BucketARN": f"arn:aws:s3:::{bucket}",
                    "BufferingHints": {"IntervalInSeconds": 0, "SizeInMBs": 1},
                },
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    deadline = time.monotonic() + 300
    while True:
        state = firehose.describe_delivery_stream(DeliveryStreamName=stream)[
            "DeliveryStreamDescription"]["DeliveryStreamStatus"]
        if state == "ACTIVE":
            break
        assert state == "CREATING" and time.monotonic() < deadline, f"the stream settled at {state!r}"
        time.sleep(2.0)
    stream_arn = f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/{stream}"
    _, put_role = _role(ctx, iam, "apigateway.amazonaws.com", [{
        "Effect": "Allow", "Action": "firehose:PutRecord", "Resource": stream_arn}])

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-fh-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    put = ag.create_resource(restApiId=api_id, parentId=root, pathPart="put")["id"]
    empty = ag.create_resource(restApiId=api_id, parentId=root, pathPart="empty")["id"]
    _method(ag, ctx.region, api_id, put, put_role,
            '{"DeliveryStreamName": "%s", "Record": {"Data": "$util.base64Encode($input.body)"}}'
            % stream)
    _method(ag, ctx.region, api_id, empty, put_role,
            '{"DeliveryStreamName": "%s", "Record": {}}' % stream)
    ag.create_deployment(restApiId=api_id, stageName="fh")
    base = ctx.rest_api_url(api_id, "fh")

    payload = json.dumps({"order": ctx.unique_name("rec-")}) + "\n"
    deadline = time.monotonic() + 150
    while True:  # a new stage and role grant answer 403 or 400 for a while
        try:
            resp = requests.post(f"{base}/put", data=payload.encode(), timeout=20,
                                 headers={"Content-Type": "application/json"},
                                 verify=ctx.http_verify)
            got = (resp.status_code, resp.text)
        except requests.ConnectionError as exc:
            got = (None, repr(exc))
        if got[0] == 200:
            break
        assert time.monotonic() < deadline, f"PutRecord through the stage never answered 200: {got!r}"
        time.sleep(2.0)
    accepted = json.loads(got[1])
    assert (sorted(accepted), accepted["Encrypted"]) == (["Encrypted", "RecordId"], False), (
        f"the PutRecord result came back as {accepted!r}"
    )

    resp = requests.post(f"{base}/empty", data=b"{}", timeout=20,
                         headers={"Content-Type": "application/json"}, verify=ctx.http_verify)
    refused = (resp.status_code, resp.headers.get("x-amzn-ErrorType"), resp.text)
    want = (400, None, json.dumps({
        "__type": "ValidationException",
        "message": "1 validation error detected: Value at 'record.data' failed to satisfy "
                   "constraint: Member must not be null",
    }, separators=(",", ":")))
    assert refused == want, f"the record without Data answered {refused!r}, expected {want!r}"

    deadline = time.monotonic() + 240
    while True:
        bodies = _objects(s3, bucket)
        if bodies or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert bodies == [payload.encode()], (
        f"the bucket holds {bodies!r}, expected exactly the one posted body {payload!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

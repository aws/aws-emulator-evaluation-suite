"""rest-api-put-record-role-not-trusting-apigateway-rejected-until-trusted."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-put-record-role-not-trusting-apigateway-rejected-until-trusted"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "apigw-kinesis-untrusted-role"}
_STAGE = "live"
_GRANT_NAME = "put-record"


def _trust(service):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PutRecord integration whose credentials role does not trust API Gateway fails the call
    with 500 and writes nothing; once its trust names API Gateway the same method writes.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream, stream_arn, shard_id = _one_shard_stream(ctx, kinesis)
    trusted_arn, _ = _writer_role(ctx, iam, stream_arn, "apigateway.amazonaws.com")
    # Same permissions, but the trust policy admits another service principal only.
    untrusted_arn, untrusted_name = _writer_role(ctx, iam, stream_arn, "lambda.amazonaws.com")

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-trust-"), tags=_TAG
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = [r for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]["id"]
    template = (
        "{\n"
        f'  "StreamName": "{stream}",\n'
        "  \"Data\": \"$util.base64Encode($input.path('$.data'))\",\n"
        '  "PartitionKey": "trust"\n'
        "}"
    )
    for part, role_arn in (("granted", trusted_arn), ("untrusted", untrusted_arn)):
        leaf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        apigw.put_method(
            restApiId=api_id, resourceId=leaf, httpMethod="PUT", authorizationType="AWS_IAM"
        )
        apigw.put_integration(
            restApiId=api_id,
            resourceId=leaf,
            httpMethod="PUT",
            type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecord",
            credentials=role_arn,
            requestParameters={
                "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
            },
            requestTemplates={"application/json": template},
            passthroughBehavior="NEVER",
        )
        apigw.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod="PUT", statusCode="200"
        )
        apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod="PUT", statusCode="200"
        )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    control = ctx.unique_name("sim2real-ctl-")
    status, body = _put_until_written(ctx, f"{base}/granted", control)
    assert status == 200 and json.loads(body).get("ShardId") == shard_id, (
        f"the trusted role's PutRecord must land on {shard_id!r}, got {status} {body[:300]!r}"
    )

    refused = ctx.unique_name("sim2real-off-")
    status, body = _signed_put(ctx, f"{base}/untrusted", {"data": refused})
    got = (status, json.loads(body))
    assert got == (500, {"message": "Internal server error"}), (
        f"a role API Gateway cannot assume must fail the call 500, got {status} {body[:300]!r}"
    )

    iam.update_assume_role_policy(
        RoleName=untrusted_name, PolicyDocument=json.dumps(_trust("apigateway.amazonaws.com"))
    )
    restored = ctx.unique_name("sim2real-fix-")
    status, body = _put_until_written(ctx, f"{base}/untrusted", restored)
    assert status == 200 and json.loads(body).get("ShardId") == shard_id, (
        f"once trusted, the same method must write, got {status} {body[:300]!r}"
    )

    landed = _shard_contents(ctx, kinesis, stream, shard_id, {control, restored})
    assert {control, restored} <= set(landed), f"stream holds {landed!r}"
    assert refused not in landed, f"the refused call still wrote its record: {landed!r}"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _one_shard_stream(ctx, kinesis):
    """(name, ARN, shard id) of a new provisioned one-shard stream that serves data calls."""
    name = ctx.unique_name("sim2real-xsvc-trust-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            break
        except ClientError as exc:
            # A just-ACTIVE stream can answer not-found to ListShards for a few seconds.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the ACTIVE stream never answered ListShards"
        time.sleep(2)
    assert len(shards) == 1, f"a ShardCount=1 stream lists {len(shards)} shards"
    return name, arn, shards[0]["ShardId"]


def _writer_role(ctx, iam, stream_arn, service):
    """(ARN, name) of a new role trusting ``service``, allowed PutRecord on the stream alone."""
    name = ctx.unique_name("sim2real-xsvc-trust-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_trust(service)),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_GRANT_NAME, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=_GRANT_NAME), "NoSuchEntity"
        )
    )
    return arn, name


def _signed_put(ctx, url, payload):
    """(status, text) of one SigV4-signed JSON PUT to the stage."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    data = json.dumps(payload).encode()
    req = AWSRequest(method="PUT", url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    resp = requests.put(
        url, data=data, headers=dict(req.headers.items()), timeout=30, verify=ctx.http_verify
    )
    return resp.status_code, resp.text


def _put_until_written(ctx, url, marker):
    """PUT until Kinesis answers with a sequence number: stage and role changes take seconds."""
    pause = 2.0
    deadline = time.monotonic() + _budget(ctx, 150.0)
    for _ in range(10):
        status, body = _signed_put(ctx, url, {"data": marker})
        if status == 200 and "SequenceNumber" in body:
            return status, body
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.7, 25.0)
    raise AssertionError(f"PUT {url} never wrote to Kinesis: {status} {body[:300]!r}")


def _shard_contents(ctx, kinesis, stream, shard_id, want):
    """Decoded data of every record on the shard, read until ``want`` is seen and the tip reached."""
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found = []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        found.extend(rec["Data"].decode() for rec in page["Records"])
        iterator = page["NextShardIterator"]
        at_tip = not page["Records"] and page.get("MillisBehindLatest") == 0
        if at_tip and want <= set(found):
            return found
        assert time.monotonic() < deadline, f"the shard read never reached {want!r}; read {found!r}"
        if not page["Records"]:
            time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

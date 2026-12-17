"""put-record-method-rejects-non-base64-text-until-octet-stream-patched-binary."""
from __future__ import annotations

import base64
import json
import time

import requests

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-method-rejects-non-base64-text-until-octet-stream-patched-binary"
GROUP = "binary-media"
SERVICES = ["apigateway", "kinesis"]

_OCTETS = "application/octet-stream"
_STAGE = "live"
# Valid base64 text (it decodes to 00 01 02 ff) and text that is not base64 at all.
_B64_TEXT = b"AAEC/w=="
_PLAIN_TEXT = b"raw#bytes!"
_PARTITION = "octets"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and re-raises anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rest_api(apigw, api_id: str) -> None:
    """DeleteRestApi, waiting out the per-account delete rate with a bounded backoff."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 20))


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _active_shard(kinesis, name: str) -> tuple[str, str]:
    """(stream ARN, its one shard id) once the stream reports ACTIVE."""
    deadline = time.monotonic() + 180
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {summary['StreamStatus']!r}"
        time.sleep(2)
    # ListShards can still answer not-found for a few seconds after the stream turns ACTIVE.
    for attempt in range(10):
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(1.5**attempt, 8))
    assert len(shards) == 1, f"a ShardCount=1 stream listed {len(shards)} shards"
    return summary["StreamARN"], shards[0]["ShardId"]


def _shard_data(kinesis, name: str, shard: str, want: int) -> list[bytes]:
    """Data of every record on ``shard`` from TRIM_HORIZON, once at least ``want`` are read."""
    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen: list[bytes] = []
    deadline = time.monotonic() + 60
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"] for r in page["Records"])
        iterator = page["NextShardIterator"]
        if len(seen) >= want and page.get("MillisBehindLatest", 0) == 0:
            return seen
        assert time.monotonic() < deadline, f"read {len(seen)} of {want} records from the shard"
        time.sleep(1)


def _post(ctx, url: str, body: bytes) -> tuple[int, bytes]:
    """(status, body) of one SigV4-signed POST of ``body`` as application/octet-stream."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": _OCTETS})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=body, headers=dict(req.headers), timeout=30,
                         verify=ctx.http_verify)
    return resp.status_code, resp.content


def _post_until_ok(ctx, url: str, body: bytes) -> tuple[int, bytes]:
    """POST until 200 while a fresh stage and its credentials role settle; at most 10 tries."""
    last = (0, b"")
    for attempt in range(10):
        last = _post(ctx, url, body)
        if last[0] == 200:
            return last
        time.sleep(min(2 * 1.6**attempt, 15))
    raise AssertionError(f"the stage never accepted the control body: {last[0]} {last[1][:300]!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A CONVERT_TO_TEXT PutRecord method treats a body as text, so Kinesis refuses non-base64 Data,
    until UpdateRestApi adds application/octet-stream to binaryMediaTypes: the same body then lands.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-configure-with-control-service-api.html
    """
    apigw = ctx.client("apigateway")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-octets-")
    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.add_tags_to_stream(StreamName=stream, Tags={"sim2real": CHECK})
    stream_arn, shard = _active_shard(kinesis, stream)

    role = ctx.unique_name("sim2real-xsvc-octets-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="put-own-stream",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}),
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-octets-api-"), tags={"sim2real": CHECK},
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="records")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST",
                     authorizationType="AWS_IAM")
    template = json.dumps(
        {"StreamName": stream, "Data": "$input.body", "PartitionKey": _PARTITION}
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecord",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={_OCTETS: template},
        passthroughBehavior="NEVER",
        contentHandling="CONVERT_TO_TEXT",
    )
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                  statusCode=status)
        extra = {"selectionPattern": pattern} if pattern else {}
        apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                       statusCode=status, **extra)
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = ctx.api_url(api_id, _STAGE) + "/records"

    # With no binary media types the body is text: valid base64 text lands decoded.
    status, body = _post_until_ok(ctx, url, _B64_TEXT)
    assert json.loads(body).get("ShardId") == shard, f"PutRecord acknowledged {body[:300]!r}"
    assert _shard_data(kinesis, stream, shard, 1) == [base64.b64decode(_B64_TEXT)], (
        "valid base64 text sent as a text body should land as the bytes it decodes to"
    )

    # Text that is not base64 reaches Kinesis verbatim as Data, which Kinesis refuses.
    status, body = _post(ctx, url, _PLAIN_TEXT)
    refusal = json.loads(body)
    assert (status, refusal) == (400, {"__type": "SerializationException"}), (
        f"non-base64 text as Data answered {status} {body[:300]!r}"
    )
    assert len(_shard_data(kinesis, stream, shard, 1)) == 1, "the refused body still landed a record"

    patched = apigw.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "add", "path": "/binaryMediaTypes/application~1octet-stream"}],
    )
    assert patched.get("binaryMediaTypes") == [_OCTETS], (
        f"UpdateRestApi answered binaryMediaTypes {patched.get('binaryMediaTypes')!r}"
    )
    assert apigw.get_rest_api(restApiId=api_id).get("binaryMediaTypes") == [_OCTETS], (
        "GetRestApi does not list application/octet-stream after the patch"
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    # Now binary: CONVERT_TO_TEXT base64-encodes the raw bytes, so a body lands as sent. The new
    # deployment reaches every serving host in time, so post until three in a row land raw.
    landed = 1
    after: list[bytes] = []
    raw_in_a_row = 0
    for attempt in range(15):
        status, body = _post(ctx, url, _B64_TEXT)
        assert status == 200, f"the base64-looking body answered {status}: {body[:300]!r}"
        landed += 1
        after.append(_shard_data(kinesis, stream, shard, landed)[-1])
        raw_in_a_row = raw_in_a_row + 1 if after[-1] == _B64_TEXT else 0
        if raw_in_a_row == 3:
            break
        time.sleep(min(1.5**attempt, 8))
    assert raw_in_a_row == 3, f"after the patch the base64-looking body landed as {after!r}"
    assert set(after) <= {_B64_TEXT, base64.b64decode(_B64_TEXT)}, (
        f"a post-patch record is neither the sent bytes nor the earlier decoding: {after!r}"
    )

    status, body = _post(ctx, url, _PLAIN_TEXT)
    assert status == 200, f"non-base64 text sent as binary answered {status}: {body[:300]!r}"
    final = _shard_data(kinesis, stream, shard, landed + 1)
    assert final[-1] == _PLAIN_TEXT and len(final) == landed + 1, (
        f"the binary body should land byte for byte as the newest record; shard ends {final[-3:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""non-base64-body-rejected-by-put-record-until-binary-media-type-is-added."""
from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "non-base64-body-rejected-by-put-record-until-binary-media-type-is-added"
GROUP = "binary-payloads"
SERVICES = ["apigateway", "kinesis"]

_MEDIA = "application/octet-stream"
_MEDIA_PATH = "/binaryMediaTypes/application~1octet-stream"
# Bytes outside the base64 alphabet, which a text body hands Kinesis as its Data member unchanged.
_RAW = "\u03a9\u2248 not base64 \u00e7".encode()
# A body Kinesis can decode, sent first as the positive control.
_CONTROL = b"QUJD"
_KEY = "refusal"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi, backing off at most 10 times while the delete rate refuses it."""
    for attempt in range(10):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))


def _delete_stream(kinesis, name: str) -> None:
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _delete_role(iam, role: str, policy: str) -> None:
    """Drop the inline policy, then the role."""
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _active_stream(kinesis, name: str) -> tuple[str, str]:
    """(stream ARN, its single shard id) once the stream is ACTIVE."""
    deadline = time.monotonic() + 120
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        status = summary["StreamStatus"]
        if status == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {status!r} past 120 s"
        time.sleep(2)
    while True:
        # A just-ACTIVE stream can still answer ListShards as not found.
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the ACTIVE stream never answered ListShards"
            time.sleep(2)
    assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
    return summary["StreamARN"], shards[0]["ShardId"]


def _signed_post(ctx, url: str, body: bytes):
    """(status, text) of one SigV4-signed POST of ``body`` as application/octet-stream."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"), env.get("AWS_SESSION_TOKEN")
    )
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": _MEDIA})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    http = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(http, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _tls(ctx):
    """An SSL context honouring ``ctx.http_verify``."""
    verify = ctx.http_verify
    if verify is False:
        unchecked = ssl.create_default_context()
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        return unchecked
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_through_stage(ctx, url: str, body: bytes) -> tuple[int, str]:
    """(status, text) once a new stage and the credentials role answer; at most 10 attempts."""
    status, text = _signed_post(ctx, url, body)
    for attempt in range(9):
        # 403/404: the new stage is not routed yet; 500: the role is not assumable yet.
        if status not in (403, 404, 500):
            break
        time.sleep(min(2 ** attempt, 16))
        status, text = _signed_post(ctx, url, body)
    return status, text


def _accepted(status: int, text: str, what: str) -> dict:
    """The PutRecord answer of a 200 response."""
    assert status == 200, f"{what} answered {status}: {text[:300]!r}"
    answer = json.loads(text)
    assert set(answer) >= {"SequenceNumber", "ShardId"}, f"PutRecord answered {answer!r}"
    return answer


def _records(kinesis, name: str, shard: str, wanted: set[str]) -> dict:
    """Records of ``shard`` keyed by sequence number, read until every ``wanted`` one is seen."""
    it = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found: dict = {}
    deadline = time.monotonic() + 60
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        for rec in page["Records"]:
            found[rec["SequenceNumber"]] = rec
        if wanted <= set(found) and page.get("MillisBehindLatest") == 0:
            return found
        assert time.monotonic() < deadline, (
            f"read {len(found)} records; {len(wanted - set(found))} acknowledged ones never appeared"
        )
        it = page["NextShardIterator"]
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Without a binary media type, a CONVERT_TO_TEXT PutRecord integration hands Kinesis a non-base64
    body as Data, which Kinesis refuses and stores nothing; once UpdateRestApi adds the type, the
    identical request stores the body's bytes unchanged.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    """
    apigw = ctx.client("apigateway")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-b64-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream), "ResourceNotFoundException"))
    stream_arn, shard = _active_stream(kinesis, stream)

    role = ctx.unique_name("sim2real-xsvc-b64-")
    policy = "put-one-stream"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role, policy), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
        }),
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-b64-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))

    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="blob")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM")
    template = json.dumps({"StreamName": stream, "PartitionKey": _KEY, "Data": "$input.body"})
    apigw.put_integration(
        restApiId=api_id,
        resourceId=res,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecord",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        contentHandling="CONVERT_TO_TEXT",
        requestTemplates={_MEDIA: template},
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        apigw.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode=code
        )
        apigw.put_integration_response(
            restApiId=api_id,
            resourceId=res,
            httpMethod="POST",
            statusCode=code,
            selectionPattern=pattern,
        )

    apigw.create_deployment(restApiId=api_id, stageName="text")
    text_url = ctx.api_url(api_id, "text") + "/blob"
    control = _accepted(*_post_through_stage(ctx, text_url, _CONTROL), "the decodable control body")

    status, text = _post_through_stage(ctx, text_url, _RAW)
    refusal = (status, json.loads(text))
    assert refusal == (400, {"__type": "SerializationException"}), (
        f"the non-base64 text body should be refused by Kinesis; the stage answered {status}: {text[:300]!r}"
    )

    added = apigw.update_rest_api(
        restApiId=api_id, patchOperations=[{"op": "add", "path": _MEDIA_PATH}]
    )
    assert added.get("binaryMediaTypes") == [_MEDIA], (
        f"UpdateRestApi add answered binaryMediaTypes {added.get('binaryMediaTypes')!r}"
    )
    apigw.create_deployment(restApiId=api_id, stageName="binary")
    restored = _accepted(
        *_post_through_stage(ctx, ctx.api_url(api_id, "binary") + "/blob", _RAW),
        "the same body once the type is binary",
    )

    wanted = {control["SequenceNumber"], restored["SequenceNumber"]}
    stored = _records(kinesis, stream, shard, wanted)
    # The refused put left nothing: the shard holds the control and the restored put alone.
    assert set(stored) == wanted, (
        f"the shard holds {len(stored)} records; expected only the 2 acknowledged puts"
    )
    assert stored[control["SequenceNumber"]]["Data"] == base64.b64decode(_CONTROL), (
        f"the control stored {stored[control['SequenceNumber']]['Data']!r}"
    )
    assert stored[restored["SequenceNumber"]]["Data"] == _RAW, (
        f"the binary-typed put stored {stored[restored['SequenceNumber']]['Data']!r}, expected {_RAW!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

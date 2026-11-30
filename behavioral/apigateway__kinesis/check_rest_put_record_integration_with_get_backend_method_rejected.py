"""rest-put-record-integration-with-get-backend-method-rejected."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-put-record-integration-with-get-backend-method-rejected"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-put-record-get-backend"}

_PUT_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')", '
    '"Data": "$util.base64Encode($input.path(\'$.note\'))", '
    '"PartitionKey": "backend-method"}'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rest_api(apigw, api_id: str) -> None:
    """DeleteRestApi, backing off while the account-wide delete rate refuses it."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
        lambda: iam.delete_role(RoleName=role),
    ):
        _teardown(undo, "NoSuchEntity")()


def _stream_active(ctx, kinesis, name: str) -> dict:
    """Poll DescribeStreamSummary until the stream reports ACTIVE."""
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r}, never ACTIVE")
        time.sleep(2.0)


def _only_shard(kinesis, name: str) -> str:
    """The one shard id, read again while a just-ACTIVE stream still answers as not found."""
    for attempt in range(10):
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
            return shards[0]["ShardId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2.0)
    raise AssertionError("ListShards never answered")


def _records_through(kinesis, name: str, shard: str, last_seq: str) -> list[dict]:
    """Every record on ``shard`` from TRIM_HORIZON up to and including ``last_seq``."""
    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen: list[dict] = []
    for _ in range(15):
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(page["Records"])
        if any(r["SequenceNumber"] == last_seq for r in seen):
            return seen
        iterator = page["NextShardIterator"]
        time.sleep(1.0)
    raise AssertionError(f"the control record never appeared in {len(seen)} records read")


def _await_role(apigw, api_id: str, resource_id: str, path: str) -> None:
    """Test-invoke a read-only GET until API Gateway assumes the new credentials role on
    three reads in a row; a role is assumable on some hosts before others."""
    clean = 0
    for _ in range(20):
        log = apigw.test_invoke_method(
            restApiId=api_id, resourceId=resource_id, httpMethod="GET", pathWithQueryString=path
        ).get("log", "")
        clean = 0 if "does not have permission to assume" in log else clean + 1
        if clean == 3:
            return
        time.sleep(2.0)
    raise AssertionError("API Gateway did not assume the credentials role on three reads in a row")


def _tls(verify):
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _call(ctx, method: str, url: str, payload: dict | None = None) -> tuple[int, str]:
    """One SigV4-signed execute-api request carrying an optional JSON body."""
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    signed = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(ctx.client("sts")._request_signer._credentials, "execute-api", ctx.region).add_auth(
        signed
    )
    req = urllib.request.Request(url, data=data, method=method, headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, context=_tls(ctx.http_verify), timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def _call_deployed(ctx, method: str, url: str, payload: dict | None = None) -> tuple[int, str]:
    """Retry only while a fresh stage still answers 403 or 404; at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        status, body = _call(ctx, method, url, payload)
        if status not in (403, 404) or attempt == 9:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    return status, body


def _kinesis_put(apigw, api_id, resource_id, role_arn, region, backend_method) -> None:
    apigw.put_method(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="PUT",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="PUT",
        type="AWS",
        integrationHttpMethod=backend_method,
        uri=f"arn:{role_arn.split(':')[1]}:apigateway:{region}:kinesis:action/PutRecord",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": _PUT_TEMPLATE},
    )
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        apigw.put_method_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="PUT", statusCode=status
        )
        extra = {"selectionPattern": pattern} if pattern else {}
        apigw.put_integration_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="PUT", statusCode=status, **extra
        )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Kinesis takes its actions only as HTTP POST: a PUT method whose AWS integration sends
    PutRecord with backend method GET is refused and writes nothing, while its POST twin
    writes the record.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-getbkstream-")
    role = ctx.unique_name("sim2real-xsvc-getbkrole-")
    policy = "write-own-stream"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "apigateway.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    stream_arn = f"arn:{role_arn.split(':')[1]}:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kinesis:PutRecord", "kinesis:DescribeStreamSummary"],
                        "Resource": stream_arn,
                    }
                ],
            }
        ),
    )

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    _stream_active(ctx, kinesis, stream)
    shard = _only_shard(kinesis, stream)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-getbkapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    streams_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named_id = apigw.create_resource(
        restApiId=api_id, parentId=streams_id, pathPart="{stream-name}"
    )["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=named_id,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=named_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:{role_arn.split(':')[1]}:apigateway:{ctx.region}:kinesis:action/DescribeStreamSummary",
        credentials=role_arn,
        passthroughBehavior="WHEN_NO_TEMPLATES",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": '{"StreamName": "$input.params(\'stream-name\')"}'},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=named_id, httpMethod="GET", statusCode="200"
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=named_id, httpMethod="GET", statusCode="200"
    )
    via_post = apigw.create_resource(restApiId=api_id, parentId=named_id, pathPart="via-post")
    via_get = apigw.create_resource(restApiId=api_id, parentId=named_id, pathPart="via-get")
    _kinesis_put(apigw, api_id, via_post["id"], role_arn, ctx.region, "POST")
    _kinesis_put(apigw, api_id, via_get["id"], role_arn, ctx.region, "GET")
    _await_role(apigw, api_id, named_id, f"/streams/{stream}")
    apigw.create_deployment(restApiId=api_id, stageName="v1")
    base = f"{ctx.api_url(api_id, 'v1')}/streams/{stream}"

    refused_note = "sent-with-get-backend"
    status, body = _call_deployed(ctx, "PUT", f"{base}/via-get", {"note": refused_note})
    assert (status, body.strip()) == (400, "<UnknownOperationException/>"), (
        f"PutRecord sent with backend method GET answered {status}: {body[:400]!r}"
    )

    control_note = "sent-with-post-backend"
    status, body = _call_deployed(ctx, "PUT", f"{base}/via-post", {"note": control_note})
    assert status == 200, f"the POST-backend twin answered {status}: {body[:400]!r}"
    control = json.loads(body)
    assert control.get("ShardId") == shard, f"the twin's record landed on {control!r}"

    apigw.update_integration(
        restApiId=api_id,
        resourceId=via_get["id"],
        httpMethod="PUT",
        patchOperations=[{"op": "replace", "path": "/httpMethod", "value": "POST"}],
    )
    apigw.create_deployment(restApiId=api_id, stageName="v1")
    restored_note = "resent-after-switch-to-post"
    pause = 2.0
    for attempt in range(10):
        status, body = _call_deployed(ctx, "PUT", f"{base}/via-get", {"note": restored_note})
        # The previous deployment can serve briefly after a redeploy; its answer wrote nothing.
        if status != 400 or attempt == 9:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    assert status == 200, f"after switching to POST the same path answered {status}: {body[:400]!r}"
    restored_seq = json.loads(body)["SequenceNumber"]

    written = _records_through(kinesis, stream, shard, restored_seq)
    notes = [r["Data"].decode() for r in written]
    assert notes == [control_note, restored_note], (
        f"the shard holds {notes!r}; only the two POST-backend writes may land, in order"
    )
    assert written[0]["SequenceNumber"] == control["SequenceNumber"], (
        "the first record on the shard is not the twin's acknowledged write"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

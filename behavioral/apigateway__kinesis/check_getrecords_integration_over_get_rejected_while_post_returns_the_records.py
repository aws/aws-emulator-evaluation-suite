"""getrecords-integration-over-get-rejected-while-post-returns-the-records."""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "getrecords-integration-over-get-rejected-while-post-returns-the-records"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "records"
_CONTENT_TYPE = {"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"}
_GET_RECORDS = '{"ShardIterator": "$input.params(\'Shard-Iterator\')"}'
# Kinesis serves its JSON actions over POST only; any other backend verb is an unknown operation.
_UNKNOWN_OPERATION = "<UnknownOperationException/>\n"


def _undo(fn, *gone_codes):
    """A teardown calling ``fn``; only the resource's own not-found codes count as done."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _within(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _await(ctx, read, done, *, want_s, what):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` otherwise."""
    end = time.monotonic() + _within(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _stream_shards(kin, name):
    """Shard ids of ``name``, or None while ListShards does not see the new stream yet."""
    try:
        return [s["ShardId"] for s in kin.list_shards(StreamName=name)["Shards"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ResourceInUseException"):
            return None
        raise


def _records_role(ctx, iam, stream_arn):
    """A role API Gateway assumes, allowed only GetRecords on the check's stream."""
    name = ctx.unique_name()
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "check", "Value": "kinesis-proxy"}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="records"), "NoSuchEntity")()
        _undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:GetRecords", "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="records", PolicyDocument=json.dumps(policy))
    return arn


def _records_method(ctx, ag, api, resource, backend_verb, role_arn):
    """GET on ``resource`` calling Kinesis GetRecords over ``backend_verb``."""
    ag.put_method(
        restApiId=api, resourceId=resource, httpMethod="GET", authorizationType="AWS_IAM",
        requestParameters={"method.request.header.Shard-Iterator": False},
    )
    ag.put_integration(
        restApiId=api,
        resourceId=resource,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod=backend_verb,
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetRecords",
        credentials=role_arn,
        requestParameters=_CONTENT_TYPE,
        requestTemplates={"application/json": _GET_RECORDS},
        passthroughBehavior="NEVER",
    )
    for status in ("200", "400"):
        ag.put_method_response(
            restApiId=api, resourceId=resource, httpMethod="GET", statusCode=status
        )
    ag.put_integration_response(
        restApiId=api, resourceId=resource, httpMethod="GET", statusCode="200"
    )
    ag.put_integration_response(
        restApiId=api, resourceId=resource, httpMethod="GET", statusCode="400",
        selectionPattern=r"4\d{2}",
    )


def _role_settled(ag, api, resource, path, iterator):
    """Test-invoke ``resource`` until three answers in a row show API Gateway assuming and using
    the new credentials role, which IAM propagates eventually."""
    clean, pause = 0, 2.0
    for _ in range(20):
        answer = ag.test_invoke_method(
            restApiId=api, resourceId=resource, httpMethod="GET", pathWithQueryString=path,
            headers={"Shard-Iterator": iterator},
        )
        text = answer.get("body", "") + answer.get("log", "")
        if "AccessDenied" in text or "assume the provided role" in text:
            clean = 0
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
            continue
        clean += 1
        if clean == 3:
            return
        time.sleep(2)
    raise AssertionError(f"the credentials role never settled: {answer.get('body', '')[:300]!r}")


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url, iterator):
    """(status, body) of one SigV4-signed GET to the stage carrying ``iterator``."""
    keys = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="GET", url=url, headers={"Shard-Iterator": iterator})
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GetRecords action integration whose backend verb is GET is refused by Kinesis as an
    unknown operation, while the same method over POST returns the stream's record for the same
    shard iterator.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name()
    role_arn = _records_role(ctx, iam, f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stream}")
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"check": "kinesis-proxy"})
    ctx.on_cleanup(
        _undo(lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")
    )
    _await(
        ctx,
        lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        want_s=180.0,
        what=f"stream {stream} becoming ACTIVE",
    )
    shard = _await(ctx, lambda: _stream_shards(kin, stream), bool, want_s=60.0,
                   what="ListShards seeing the new stream")[0]
    marker = ctx.unique_name("record-")
    kin.put_record(StreamName=stream, Data=marker.encode(), PartitionKey="one")
    iterator = kin.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]

    api = ag.create_rest_api(
        name=ctx.unique_name(), tags={"check": "kinesis-proxy"}
    )["id"]
    ctx.on_cleanup(_undo(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api, parentId=streams, pathPart="{stream-name}")["id"]
    over_post = ag.create_resource(restApiId=api, parentId=named, pathPart="records")["id"]
    over_get = ag.create_resource(restApiId=api, parentId=named, pathPart="records-over-get")["id"]
    _records_method(ctx, ag, api, over_post, "POST", role_arn)
    _records_method(ctx, ag, api, over_get, "GET", role_arn)
    _role_settled(ag, api, over_post, f"/streams/{stream}/records", iterator)
    ag.create_deployment(restApiId=api, stageName=_STAGE)
    base = ctx.api_url(api, _STAGE)

    status, body = _signed_get(ctx, f"{base}/streams/{stream}/records-over-get", iterator)
    assert (status, body) == (400, _UNKNOWN_OPERATION), (
        f"GetRecords over a GET backend answered {status} {body[:300]!r}; "
        f"expected 400 {_UNKNOWN_OPERATION!r}"
    )

    pause = 2.0
    for _ in range(10):
        status, body = _signed_get(ctx, f"{base}/streams/{stream}/records", iterator)
        if not (status == 400 and "AccessDeniedException" in body):
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    assert status == 200, f"GetRecords over POST answered {status} {body[:300]!r}"
    page = json.loads(body)
    data = [base64.b64decode(r["Data"]).decode() for r in page["Records"]]
    assert data == [marker], f"GetRecords over POST returned {data!r}; expected [{marker!r}]"
    following = page.get("NextShardIterator")
    assert isinstance(following, str) and following, (
        f"GetRecords returned no NextShardIterator: {body[:300]!r}"
    )
    status, body = _signed_get(ctx, f"{base}/streams/{stream}/records", following)
    assert status == 200, f"GetRecords on the next iterator answered {status} {body[:300]!r}"
    rest = json.loads(body)["Records"]
    assert rest == [], f"GetRecords past the only record returned {len(rest)} more records"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

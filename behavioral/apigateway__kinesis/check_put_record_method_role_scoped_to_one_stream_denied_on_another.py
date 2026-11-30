"""put-record-method-role-scoped-to-one-stream-denied-on-another."""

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

CHECK = "put-record-method-role-scoped-to-one-stream-denied-on-another"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "v1"
_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')", '
    '"Data": "$util.base64Encode($input.json(\'$.Data\'))", '
    '"PartitionKey": "$input.path(\'$.PartitionKey\')"}'
)


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stream_gone(kinesis, name: str) -> bool:
    try:
        kinesis.describe_stream_summary(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_stream(ctx, kinesis, name: str) -> None:
    """Delete the stream and wait until Kinesis no longer knows it."""
    _teardown(lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        if _stream_gone(kinesis, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name} still present after its delete")
        time.sleep(2)


def _shard_ids(kinesis, name: str):
    """The stream's shard ids, or None while ListShards does not see the new stream yet."""
    try:
        return [s["ShardId"] for s in kinesis.list_shards(StreamName=name)["Shards"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ResourceInUseException"):
            return None
        raise


def _one_shard_stream(ctx, kinesis, name: str):
    """Create a one-shard stream, register its delete, wait until it serves; ``(arn, shard id)``."""
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_stream(ctx, kinesis, n))
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        shards = _shard_ids(kinesis, name) if summary["StreamStatus"] == "ACTIVE" else None
        if shards:
            assert len(shards) == 1, f"a ShardCount=1 stream listed shards {shards!r}"
            return summary["StreamARN"], shards[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {summary['StreamStatus']!r}, shards {shards!r}: not ready")
        time.sleep(2)


def _drop_role(iam, name: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="kinesis-access"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _gateway_role(ctx, iam, statements: list) -> str:
    """A role API Gateway assumes, holding only ``statements``; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-agw-kds-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    iam.put_role_policy(RoleName=name, PolicyName="kinesis-access",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return arn


def _drop_api(ctx, ag, api_id: str) -> None:
    """Delete the REST API, backing off while DeleteRestApi's own rate limit refuses it."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        left = ctx.time_left()
        time.sleep(min(6.0 * (attempt + 1), 20.0, max(1.0, (left or 60.0) - 5.0)))


def _kinesis_method(ag, ctx, api_id, resource_id, verb, action, role_arn, template, params):
    """An IAM-authorized method whose AWS integration calls Kinesis ``action`` with ``template``."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                  authorizationType="AWS_IAM", requestParameters=params)
    ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
        credentials=role_arn, passthroughBehavior="NEVER",
        requestParameters={"integration.request.header.Content-Type":
                           "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": template})
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                               statusCode=status)
        extra = {} if pattern is None else {"selectionPattern": pattern}
        ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                                    statusCode=status, **extra)


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed(ctx, verb: str, url: str, *, headers=None, body: bytes = b""):
    """``(status, text)`` of one SigV4-signed execute-api request."""
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    creds = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method=verb, url=url, data=body, headers=hdrs)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body or None, method=verb, headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_ssl(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _until_ok(ctx, verb: str, url: str, what: str, **kw):
    """Repeat a signed call, at most 10 times with backoff, while the stage or the role is still
    propagating; return its JSON."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    for attempt in range(10):
        status, text = _signed(ctx, verb, url, **kw)
        if status == 200:
            return json.loads(text)
        if time.monotonic() > deadline:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"{what}: last answer {status} {text[:300]!r}, never 200")


def _all_records(ctx, kinesis, name: str, shard_id: str) -> list:
    """Every record's Data on the shard, read from its oldest record to the tip."""
    iterator = kinesis.get_shard_iterator(StreamName=name, ShardId=shard_id,
                                          ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    seen: list = []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"] for r in page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the shard of {name} was never read to its tip; read {seen!r}")
        iterator = page["NextShardIterator"]
        if not page["Records"]:
            time.sleep(1)


def _grant(iam, role_arn: str, arns: list) -> None:
    iam.put_role_policy(
        RoleName=role_arn.rsplit("/", 1)[1], PolicyName="kinesis-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": arns}]}))


def _settled(ctx, verb: str, url: str, **kw):
    """One signed call, repeated at most 10 times while the gateway answers 500 because a new
    method's credentials are not yet usable."""
    for attempt in range(10):
        got = _signed(ctx, verb, url, **kw)
        if got[0] != 500:
            return got
        time.sleep(min(2 * (attempt + 1), 8))
    return got


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutRecord integration whose credentials role allows only one stream writes there but is
    refused by Kinesis with AccessDeniedException on a second stream, which stays empty, until the
    role's policy also names that stream.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    granted = ctx.unique_name("sim2real-xsvc-kds-put-")
    granted_arn, granted_shard = _one_shard_stream(ctx, kinesis, granted)
    other = ctx.unique_name("sim2real-xsvc-kds-put-")
    other_arn, other_shard = _one_shard_stream(ctx, kinesis, other)
    role_arn = _gateway_role(ctx, iam, [
        {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": granted_arn}])
    role_name = role_arn.rsplit("/", 1)[1]

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-kds-proxy-"),
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ctx, ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api_id, parentId=streams, pathPart="{stream-name}")["id"]
    record = ag.create_resource(restApiId=api_id, parentId=named, pathPart="record")["id"]
    _kinesis_method(ag, ctx, api_id, record, "PUT", "PutRecord", role_arn, _TEMPLATE,
                    {"method.request.path.stream-name": True})
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/streams"
    marker = ctx.unique_name("payload-")
    body = json.dumps({"Data": marker, "PartitionKey": "pk"}).encode()
    # $input.json keeps the JSON quotes around the string value it selects.
    stored = json.dumps(marker).encode()

    put = _until_ok(ctx, "PUT", f"{base}/{granted}/record", "PUT to the granted stream", body=body)
    assert put.get("ShardId") == granted_shard, f"PutRecord answered {put!r}"
    granted_data = _all_records(ctx, kinesis, granted, granted_shard)
    assert granted_data == [stored], f"the granted stream holds {granted_data!r}, not [{stored!r}]"

    status, text = _settled(ctx, "PUT", f"{base}/{other}/record", body=body)
    denial = json.loads(text) if text.startswith("{") else {}
    want = (400, "AccessDeniedException",
            f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/BackplaneAssumeRoleSession "
            f"is not authorized to perform: kinesis:PutRecord on resource: {other_arn} because no "
            f"identity-based policy allows the kinesis:PutRecord action")
    assert (status, denial.get("__type"), denial.get("Message")) == want, (
        f"PutRecord on the stream the role does not name should be denied {want[:2]!r}, "
        f"answered {status} {text[:400]!r}"
    )
    other_data = _all_records(ctx, kinesis, other, other_shard)
    assert other_data == [], f"the denied PutRecord still wrote {other_data!r}"

    _grant(iam, role_arn, [granted_arn, other_arn])
    _until_ok(ctx, "PUT", f"{base}/{other}/record", "PUT once the role names the stream",
              body=body)
    other_data = _all_records(ctx, kinesis, other, other_shard)
    assert other_data == [stored], (
        f"once granted, the second stream should hold [{stored!r}], holds {other_data!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

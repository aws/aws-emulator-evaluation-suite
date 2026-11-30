"""delete-method-backed-by-post-deletes-the-stream."""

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

CHECK = "delete-method-backed-by-post-deletes-the-stream"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "v1"
_TEMPLATE = '{"StreamName": "$input.params(\'stream-name\')"}'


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


def _kinesis_method(ag, ctx, api_id, resource_id, verb, action, role_arn, template, params,
                    backend_verb="POST"):
    """An IAM-authorized method whose AWS integration sends Kinesis ``action`` with ``template``
    as an HTTP ``backend_verb`` request."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb,
                  authorizationType="AWS_IAM", requestParameters=params)
    ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="AWS",
        integrationHttpMethod=backend_verb,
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
            return json.loads(text) if text else {}
        if time.monotonic() > deadline:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"{what}: last answer {status} {text[:300]!r}, never 200")


def _settled(ctx, verb: str, url: str, **kw):
    """One signed call, repeated at most 10 times while the gateway answers 500 because a new
    method's credentials are not yet usable."""
    for attempt in range(10):
        got = _signed(ctx, verb, url, **kw)
        if got[0] != 500:
            return got
        time.sleep(min(2 * (attempt + 1), 8))
    return got


@tags("plane:data", "axis:happy-path", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control")
def run(ctx) -> None:
    """A DELETE method whose AWS integration sends DeleteStream to Kinesis as an HTTP POST deletes
    the stream, while the same integration sent as an HTTP DELETE is refused by Kinesis as an
    unknown operation and leaves the stream ACTIVE.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-kds-del-")
    stream_arn, _ = _one_shard_stream(ctx, kinesis, stream)
    role_arn = _gateway_role(ctx, iam, [{
        "Effect": "Allow", "Action": ["kinesis:DeleteStream", "kinesis:DescribeStreamSummary"],
        "Resource": stream_arn}])

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-kds-proxy-"),
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ctx, ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api_id, parentId=streams, pathPart="{stream-name}")["id"]
    verbatim = ag.create_resource(restApiId=api_id, parentId=named, pathPart="verbatim")["id"]
    params = {"method.request.path.stream-name": True}
    _kinesis_method(ag, ctx, api_id, named, "GET", "DescribeStreamSummary", role_arn, _TEMPLATE,
                    params)
    _kinesis_method(ag, ctx, api_id, named, "DELETE", "DeleteStream", role_arn, _TEMPLATE, params)
    _kinesis_method(ag, ctx, api_id, verbatim, "DELETE", "DeleteStream", role_arn, _TEMPLATE,
                    params, backend_verb="DELETE")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}"

    # The same role and stage answer a POST-backed read first, so the role is usable.
    described = _until_ok(ctx, "GET", base, "GET stream")
    status_seen = described.get("StreamDescriptionSummary", {}).get("StreamStatus")
    assert status_seen == "ACTIVE", f"GET stream should describe it ACTIVE: {described!r}"

    got = _settled(ctx, "DELETE", f"{base}/verbatim", body=b"{}")
    assert (got[0], got[1].strip()) == (400, "<UnknownOperationException/>"), (
        f"DeleteStream sent as HTTP DELETE should be refused 400 <UnknownOperationException/>, "
        f"answered {got!r}"
    )
    after_refusal = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert after_refusal["StreamStatus"] == "ACTIVE", (
        f"the refused delete left the stream {after_refusal['StreamStatus']!r}, not ACTIVE"
    )

    deleted = _settled(ctx, "DELETE", base, body=b"{}")
    assert deleted == (200, ""), f"DELETE backed by POST should answer 200 empty, got {deleted!r}"
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        if _stream_gone(kinesis, stream):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {stream} still listed after the DELETE method ran")
        time.sleep(2)

    status, text = _signed(ctx, "GET", base)
    gone = json.loads(text) if text.startswith("{") else {}
    want = (400, "ResourceNotFoundException",
            f"Stream {stream} under account {ctx.account} not found.")
    assert (status, gone.get("__type"), gone.get("message")) == want, (
        f"GET stream after the delete should answer {want[:2]!r} naming the stream, answered "
        f"{status} {text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

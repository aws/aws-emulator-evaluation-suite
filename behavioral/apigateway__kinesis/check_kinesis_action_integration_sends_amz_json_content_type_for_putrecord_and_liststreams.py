"""kinesis-action-integration-sends-amz-json-content-type-for-putrecord-and-liststreams."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-action-integration-sends-amz-json-content-type-for-putrecord-and-liststreams"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "proxy"
_JSON_11 = "application/x-amz-json-1.1"
_CONTENT_TYPE_MAPPING = {"integration.request.header.Content-Type": f"'{_JSON_11}'"}
_PUT_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')",'
    ' "Data": "$util.base64Encode($input.path(\'$.payload\'))",'
    ' "PartitionKey": "$input.path(\'$.key\')"}'
)
_LIST_TEMPLATE = (
    "{#if($input.params('after') != \"\")"
    "\"ExclusiveStartStreamName\": \"$input.params('after')\",#end \"Limit\": 100}"
)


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


def _proxy_role(ctx, iam, stream_arn):
    """A role API Gateway assumes, allowed ListStreams and PutRecord on the check's stream."""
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
        Tags=[{"Key": "check", "Value": CHECK[:200]}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="kinesis"), "NoSuchEntity")()
        _undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"},
            {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="kinesis", PolicyDocument=json.dumps(policy))
    return arn


def _add_kinesis_method(ctx, ag, api, resource, verb, action, template, role_arn, mapping):
    """``verb`` on ``resource`` as an AWS integration calling Kinesis ``action`` over POST."""
    ag.put_method(
        restApiId=api, resourceId=resource, httpMethod=verb, authorizationType="AWS_IAM"
    )
    ag.put_integration(
        restApiId=api,
        resourceId=resource,
        httpMethod=verb,
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
        credentials=role_arn,
        requestParameters=mapping,
        requestTemplates={"application/json": template},
        passthroughBehavior="NEVER",
    )
    for status in ("200", "400"):
        ag.put_method_response(
            restApiId=api, resourceId=resource, httpMethod=verb, statusCode=status
        )
    ag.put_integration_response(
        restApiId=api, resourceId=resource, httpMethod=verb, statusCode="200"
    )
    ag.put_integration_response(
        restApiId=api, resourceId=resource, httpMethod=verb, statusCode="400",
        selectionPattern=r"4\d{2}",
    )


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call_stage(ctx, verb, url, payload=None):
    """(status, body) of one SigV4-signed ``verb`` to the stage."""
    data = None if payload is None else json.dumps(payload).encode()
    keys = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method=verb, url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method=verb, headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _until_role_works(attempt):
    """Repeat ``attempt`` while the new credentials role is still propagating (at most 10 tries)."""
    pause = 2.0
    for _ in range(10):
        status, body = attempt()
        if "AccessDenied" not in body and "assume the provided role" not in body:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"the credentials role never took effect; last answer {status} {body[:300]!r}")


def _role_settled(ag, api, resource, path):
    """Test-invoke ``resource`` until three answers in a row show API Gateway assuming and using
    the new credentials role, which IAM propagates eventually."""
    clean, pause = 0, 2.0
    for _ in range(20):
        answer = ag.test_invoke_method(
            restApiId=api, resourceId=resource, httpMethod="GET", pathWithQueryString=path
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


def _endpoint_headers(log):
    """The header map of the ``Endpoint request headers`` line of a test-invoke execution log."""
    match = re.search(r"Endpoint request headers: \{(.*)\}\s*$", log, re.MULTILINE)
    assert match, f"the execution log has no endpoint request headers line: {log[:300]!r}"
    pairs = {}
    for part in match.group(1).split(", "):
        key, sep, value = part.partition("=")
        if sep:
            pairs[key] = value
    return pairs


def _test_invoke(ag, api, resource, verb, *, body, path):
    """One test invocation, repeated only while the credentials role is still propagating."""
    pause = 2.0
    for _ in range(10):
        answer = ag.test_invoke_method(
            restApiId=api, resourceId=resource, httpMethod=verb, pathWithQueryString=path,
            body=body, headers={"Content-Type": "application/json"},
        )
        text = answer.get("body", "") + answer.get("log", "")
        if "AccessDenied" not in text and "assume the provided role" not in text:
            return answer
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"the credentials role never took effect: {answer.get('body', '')[:300]!r}")


def _records_on(kin, ctx, name, shard, want):
    """Every record data string read from ``shard`` until all of ``want`` have been seen."""
    it = kin.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen = []
    end = time.monotonic() + _within(ctx, 60.0)
    while True:
        page = kin.get_records(ShardIterator=it, Limit=100)
        seen.extend(r["Data"].decode() for r in page["Records"])
        it = page["NextShardIterator"]
        if set(want) <= set(seen) and page["MillisBehindLatest"] == 0:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"records {want!r} never all arrived; read {seen!r}")
        if not page["Records"]:
            time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A test invocation of a Kinesis action integration sends PutRecord and ListStreams as
    application/x-amz-json-1.1 with the action's X-Amz-Target, with or without the Content-Type
    header mapping, and the records put by test invocation and through the stage land on the stream.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name()
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"check": "kinesis-proxy"})
    ctx.on_cleanup(
        _undo(lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")
    )
    summary = _await(
        ctx,
        lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        want_s=180.0,
        what=f"stream {stream} becoming ACTIVE",
    )
    role_arn = _proxy_role(ctx, iam, summary["StreamARN"])
    shards = _await(ctx, lambda: _stream_shards(kin, stream), bool, want_s=60.0,
                    what="ListShards seeing the new stream")

    api = ag.create_rest_api(
        name=ctx.unique_name(), tags={"check": "kinesis-proxy"}
    )["id"]
    ctx.on_cleanup(_undo(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api, parentId=streams, pathPart="{stream-name}")["id"]
    mapped_put = ag.create_resource(restApiId=api, parentId=named, pathPart="record")["id"]
    bare_put = ag.create_resource(restApiId=api, parentId=named, pathPart="record-unmapped")["id"]
    bare_list = ag.create_resource(restApiId=api, parentId=root, pathPart="streams-unmapped")["id"]
    _add_kinesis_method(ctx, ag, api, streams, "GET", "ListStreams", _LIST_TEMPLATE, role_arn,
                        _CONTENT_TYPE_MAPPING)
    _add_kinesis_method(ctx, ag, api, bare_list, "GET", "ListStreams", _LIST_TEMPLATE, role_arn, {})
    _add_kinesis_method(ctx, ag, api, mapped_put, "PUT", "PutRecord", _PUT_TEMPLATE, role_arn,
                        _CONTENT_TYPE_MAPPING)
    _add_kinesis_method(ctx, ag, api, bare_put, "PUT", "PutRecord", _PUT_TEMPLATE, role_arn, {})

    _role_settled(ag, api, streams, "/streams")
    via_test = {
        "record": ctx.unique_name("mapped-"),
        "record-unmapped": ctx.unique_name("unmapped-"),
    }
    for resource, leaf in ((mapped_put, "record"), (bare_put, "record-unmapped")):
        answer = _test_invoke(
            ag, api, resource, "PUT", path=f"/streams/{stream}/{leaf}",
            body=json.dumps({"payload": via_test[leaf], "key": "pk"}),
        )
        sent = _endpoint_headers(answer["log"])
        assert sent.get("Content-Type") == _JSON_11, (
            f"/{leaf} sent PutRecord with Content-Type {sent.get('Content-Type')!r}, not {_JSON_11!r}"
        )
        assert sent.get("X-Amz-Target") == "Kinesis_20131202.PutRecord", (
            f"/{leaf} sent X-Amz-Target {sent.get('X-Amz-Target')!r}"
        )
        put = json.loads(answer["body"])
        assert answer["status"] == 200 and put.get("ShardId") in shards, (
            f"/{leaf} PutRecord answered {answer['status']} {answer['body'][:300]!r}"
        )

    for resource, path in ((streams, "/streams"), (bare_list, "/streams-unmapped")):
        answer = _test_invoke(ag, api, resource, "GET", path=path, body="")
        sent = _endpoint_headers(answer["log"])
        assert sent.get("Content-Type") == _JSON_11, (
            f"{path} sent ListStreams with Content-Type {sent.get('Content-Type')!r}"
        )
        assert sent.get("X-Amz-Target") == "Kinesis_20131202.ListStreams", (
            f"{path} sent X-Amz-Target {sent.get('X-Amz-Target')!r}"
        )
        assert answer["status"] == 200 and "StreamNames" in json.loads(answer["body"]), (
            f"{path} ListStreams answered {answer['status']} {answer['body'][:300]!r}"
        )

    ag.create_deployment(restApiId=api, stageName=_STAGE)
    base = ctx.api_url(api, _STAGE)
    staged = ctx.unique_name("staged-")
    status, body = _until_role_works(
        lambda: _call_stage(ctx, "PUT", f"{base}/streams/{stream}/record",
                            {"payload": staged, "key": "pk"})
    )
    assert status == 200 and json.loads(body).get("ShardId") in shards, (
        f"PUT /streams/{{stream-name}}/record through the stage answered {status} {body[:300]!r}"
    )

    found, after = [], ""
    for _ in range(20):
        query = f"?after={after}" if after else ""
        status, body = _call_stage(ctx, "GET", f"{base}/streams{query}")
        assert status == 200, f"GET /streams through the stage answered {status} {body[:300]!r}"
        page = json.loads(body)
        found.extend(page["StreamNames"])
        if stream in found or not page["HasMoreStreams"] or not page["StreamNames"]:
            break
        after = page["StreamNames"][-1]
    assert stream in found, f"GET /streams never listed the check's stream; saw {len(found)} names"

    want = [via_test["record"], via_test["record-unmapped"], staged]
    seen = _records_on(kin, ctx, stream, shards[0], want)
    assert sorted(seen) == sorted(want), (
        f"the stream holds {seen!r}; expected exactly the three put records {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

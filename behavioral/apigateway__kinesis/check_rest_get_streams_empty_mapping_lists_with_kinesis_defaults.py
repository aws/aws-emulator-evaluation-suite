"""rest-get-streams-empty-mapping-lists-with-kinesis-defaults."""

from __future__ import annotations

import json
import time

import requests

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-get-streams-empty-mapping-lists-with-kinesis-defaults"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-get-streams-defaults"}
_STAGE = "live"


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, want_s):
    """``want_s``, shortened to what the runner still leaves this check."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _make_stream(ctx, kinesis, name):
    """A one-shard stream, deleted at cleanup, returned once ACTIVE as its summary."""
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags=_TAG)

    def drop():
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
        )

    ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]


def _make_list_role(ctx):
    """A role API Gateway assumes, allowed kinesis:ListStreams and nothing else."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-lsrole-")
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
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="list-streams", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="list-streams"),
            "NoSuchEntity",
        )
    )
    return arn


def _get_method_to_list_streams(ctx, ag, api_id, resource_id, role_arn, template):
    """GET on the resource, integrated with Kinesis ListStreams over POST with ``template``."""
    ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="AWS_IAM"
    )
    ag.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/ListStreams",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": template},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for status, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode=status
        )
        ag.put_integration_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod="GET",
            statusCode=status,
            selectionPattern=pattern,
        )


def _signed_get(ctx, url):
    """(status, body) of one SigV4-signed GET to the stage; status None on a transport error."""
    creds = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    prepared = AWSRequest(method="GET", url=url, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(prepared)
    try:
        resp = requests.get(url, headers=dict(prepared.headers), timeout=20, verify=ctx.http_verify)
    except requests.RequestException:
        return None, ""
    return resp.status_code, resp.text


def _get_until(ctx, url, accept, what, want_s=120.0):
    """Signed GETs until ``accept(status, body)``; the role and stage propagate meanwhile."""
    deadline = time.monotonic() + _wait_s(ctx, want_s)
    while True:
        status, body = _signed_get(ctx, url)
        if accept(status, body):
            return status, body
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last answer {status} {body[:300]!r}")
        time.sleep(2)


def _as_object(body):
    try:
        parsed = json.loads(body)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GET method whose Kinesis ListStreams mapping sends an empty object lists the streams
    exactly as a ListStreams call with no Limit or ExclusiveStartStreamName does, while the same
    integration with both set returns one page: the next stream, with more still to list.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_ListStreams.html
    """
    kinesis = ctx.client("kinesis")
    ag = ctx.client("apigateway")
    stem = ctx.unique_name("sim2real-xsvc-lsdef-")
    first, second, third = f"{stem}-a", f"{stem}-b", f"{stem}-c"
    summaries = {name: _make_stream(ctx, kinesis, name) for name in (first, second, third)}
    role_arn = _make_list_role(ctx)

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-lsapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="streams")["id"]
    _get_method_to_list_streams(ctx, ag, api_id, streams_id, role_arn, "{}")
    after_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="after-first")["id"]
    explicit = json.dumps({"ExclusiveStartStreamName": first, "Limit": 1})
    _get_method_to_list_streams(ctx, ag, api_id, after_id, role_arn, explicit)
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    base = ctx.api_url(api_id, _STAGE)
    # The empty mapping carries no paging member, so Kinesis answers with its own defaults: the
    # same streams an SDK ListStreams with no arguments returns, all of the check's among them.
    _, body = _get_until(
        ctx,
        f"{base}/streams",
        lambda s, b: s == 200 and set(summaries) <= set(_as_object(b).get("StreamNames", [])),
        "GET /streams never listed all of the check's streams",
    )
    listed = json.loads(body)
    direct = kinesis.list_streams()
    ours = [n for n in listed["StreamNames"] if n.startswith(stem)]
    assert ours == [first, second, third], (
        f"the empty mapping listed the check's streams as {ours!r}, "
        f"expected {[first, second, third]!r}"
    )
    direct_ours = [n for n in direct["StreamNames"] if n.startswith(stem)]
    assert ours == direct_ours, (
        f"the empty mapping listed {ours!r} of the check's streams, ListStreams with no "
        f"arguments lists {direct_ours!r}"
    )
    by_name = {s["StreamName"]: s for s in listed.get("StreamSummaries", [])}
    for name, summary in summaries.items():
        assert name in by_name, f"StreamSummaries through the stage omits {name!r}: {sorted(by_name)!r}"
        assert by_name[name]["StreamARN"] == summary["StreamARN"], (
            f"{name!r} is listed with ARN {by_name[name]['StreamARN']!r}, "
            f"DescribeStreamSummary says {summary['StreamARN']!r}"
        )
        assert by_name[name]["StreamStatus"] == "ACTIVE", (
            f"{name!r} is listed as {by_name[name]['StreamStatus']!r}, expected 'ACTIVE'"
        )

    # Both members set: the page starts after the first stream and Limit cuts it to one name.
    # The three names differ only in their last character, so nothing sorts between them, and
    # the third stream still follows the page.
    _, body = _get_until(
        ctx,
        f"{base}/after-first",
        lambda s, b: s == 200 and "StreamNames" in _as_object(b),
        "GET /after-first never answered with a ListStreams page",
    )
    page = json.loads(body)
    assert page["StreamNames"] == [second], (
        f"a mapping with ExclusiveStartStreamName and Limit 1 listed {page['StreamNames']!r}, "
        f"expected only the stream after it"
    )
    assert page["HasMoreStreams"] is True, (
        f"a Limit 1 page with a stream still after it carries HasMoreStreams "
        f"{page['HasMoreStreams']!r}, expected True"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

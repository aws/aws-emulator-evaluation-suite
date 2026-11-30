"""createstream-integration-over-get-rejected-while-post-creates-the-stream."""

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

CHECK = "createstream-integration-over-get-rejected-while-post-creates-the-stream"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "admin"
_CONTENT_TYPE = {"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"}
_NAMED = '{"StreamName": "$input.params(\'stream-name\')"}'
_CREATE = (
    '{"ShardCount": 1, "StreamName": "$input.params(\'stream-name\')",'
     ' "Tags": {"check": "kinesis-proxy"}}'
)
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


def _status_of(kin, name):
    """The stream's status, or None once Kinesis reports it does not exist."""
    try:
        return kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await_status(ctx, kin, name, wanted, want_s):
    end = time.monotonic() + _within(ctx, want_s)
    while True:
        status = _status_of(kin, name)
        if status in wanted:
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stream {name} stayed {status!r}, never one of {wanted!r}")
        time.sleep(2)


def _remove_stream(ctx, kin, name):
    """Delete ``name`` if it exists, once it is out of CREATING, and wait until it is gone."""
    if _await_status(ctx, kin, name, {None, "ACTIVE", "DELETING"}, 120.0) == "ACTIVE":
        _undo(lambda: kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
              "ResourceNotFoundException")()
    _await_status(ctx, kin, name, {None}, 120.0)


def _admin_role(ctx, iam, stream_arns):
    """A role API Gateway assumes, allowed to create, tag, describe and delete the named streams."""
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
        _undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="admin"), "NoSuchEntity")()
        _undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    actions = [
        "kinesis:CreateStream",
        "kinesis:AddTagsToStream",
        "kinesis:DescribeStreamSummary",
        "kinesis:DeleteStream",
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": stream_arns}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="admin", PolicyDocument=json.dumps(policy))
    return arn


def _stream_method(ctx, ag, api, resource, verb, action, template, role_arn, backend_verb="POST"):
    """``verb`` on ``resource`` calling Kinesis ``action`` over ``backend_verb``."""
    ag.put_method(
        restApiId=api, resourceId=resource, httpMethod=verb, authorizationType="AWS_IAM"
    )
    ag.put_integration(
        restApiId=api,
        resourceId=resource,
        httpMethod=verb,
        type="AWS",
        integrationHttpMethod=backend_verb,
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
        credentials=role_arn,
        requestParameters=_CONTENT_TYPE,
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


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed(ctx, verb, url):
    """(status, body) of one SigV4-signed ``verb`` with an empty JSON body."""
    data = b"{}"
    keys = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method=verb, url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method=verb, headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _signed_past_iam(ctx, verb, url):
    """``_signed`` repeated while Kinesis still refuses the new role (at most 10 tries)."""
    pause = 2.0
    for _ in range(10):
        status, body = _signed(ctx, verb, url)
        if not (status == 400 and "AccessDeniedException" in body):
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    return status, body


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A CreateStream action integration whose backend verb is GET is refused as an unknown
    operation and creates nothing, while the same mapping over POST creates the one-shard tagged
    stream that the DeleteStream method then removes.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    created = ctx.unique_name()
    refused = ctx.unique_name()
    arn_of = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/"
    role_arn = _admin_role(ctx, iam, [arn_of + created, arn_of + refused])
    for name in (created, refused):
        ctx.on_cleanup(lambda n=name: _remove_stream(ctx, kin, n))

    api = ag.create_rest_api(
        name=ctx.unique_name(), tags={"check": "kinesis-proxy"}
    )["id"]
    ctx.on_cleanup(_undo(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    streams = ag.create_resource(restApiId=api, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api, parentId=streams, pathPart="{stream-name}")["id"]
    via_get = ag.create_resource(restApiId=api, parentId=root, pathPart="via-get")["id"]
    via_get_named = ag.create_resource(restApiId=api, parentId=via_get, pathPart="{stream-name}")["id"]
    _stream_method(ctx, ag, api, named, "POST", "CreateStream", _CREATE, role_arn)
    _stream_method(ctx, ag, api, named, "GET", "DescribeStreamSummary", _NAMED, role_arn)
    _stream_method(ctx, ag, api, named, "DELETE", "DeleteStream", _NAMED, role_arn)
    _stream_method(ctx, ag, api, via_get_named, "POST", "CreateStream", _CREATE, role_arn,
                   backend_verb="GET")
    _role_settled(ag, api, named, f"/streams/{created}")
    ag.create_deployment(restApiId=api, stageName=_STAGE)
    base = ctx.api_url(api, _STAGE)

    status, body = _signed(ctx, "POST", f"{base}/via-get/{refused}")
    assert (status, body) == (400, _UNKNOWN_OPERATION), (
        f"CreateStream over a GET backend answered {status} {body[:300]!r}; "
        f"expected 400 {_UNKNOWN_OPERATION!r}"
    )
    try:
        kin.describe_stream_summary(StreamName=refused)
        raise AssertionError(f"the refused CreateStream still created stream {refused}")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == (
        "ResourceNotFoundException", f"Stream {refused} under account {ctx.account} not found."
    ), f"describing the stream the refused call named gave {got!r}"

    status, body = _signed_past_iam(ctx, "POST", f"{base}/streams/{created}")
    assert status == 200, f"CreateStream over POST answered {status} {body[:300]!r}"
    _await_status(ctx, kin, created, {"ACTIVE"}, 180.0)
    summary = kin.describe_stream_summary(StreamName=created)["StreamDescriptionSummary"]
    assert summary["OpenShardCount"] == 1, (
        f"the created stream has {summary['OpenShardCount']!r} open shards; the template asked 1"
    )
    assert summary["StreamModeDetails"]["StreamMode"] == "PROVISIONED", (
        f"the created stream is {summary['StreamModeDetails']!r}; ShardCount implies PROVISIONED"
    )
    stream_tags = {t["Key"]: t["Value"] for t in kin.list_tags_for_stream(StreamName=created)["Tags"]}
    assert stream_tags == {"check": "kinesis-proxy"}, (
        f"the created stream carries tags {stream_tags!r}; the template set check=kinesis-proxy"
    )

    status, body = _signed(ctx, "DELETE", f"{base}/streams/{created}")
    assert status == 200, f"DeleteStream over POST answered {status} {body[:300]!r}"
    _await_status(ctx, kin, created, {None}, 180.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

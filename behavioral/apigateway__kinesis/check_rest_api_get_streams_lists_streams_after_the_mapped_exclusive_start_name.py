"""rest-api-get-streams-lists-streams-after-the-mapped-exclusive-start-name."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-get-streams-lists-streams-after-the-mapped-exclusive-start-name"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "prod"
_AMZ_JSON = "application/x-amz-json-1.1"
_LIST_TEMPLATE = '{"ExclusiveStartStreamName": "$input.params(\'after\')", "Limit": 10}'
_MAX_PAGES = 15


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _iam_get(ctx, client, url):
    """A GET signed for execute-api: (status, text), status None when nothing answered."""
    creds = client._request_signer._credentials.get_frozen_credentials()
    req_to_sign = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req_to_sign)
    req = urllib.request.Request(url, method="GET", headers=dict(req_to_sign.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _stage_page(ctx, client, base, after):
    """One ListStreams page through the stage, retried at most 10 times while the role propagates."""
    url = f"{base}?" + urllib.parse.urlencode({"after": after})
    pause = 2.0
    status, text = None, ""
    for _ in range(10):
        status, text = _iam_get(ctx, client, url)
        if status == 200 and '"StreamNames"' in text:
            return json.loads(text)
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"GET /streams never returned a ListStreams answer: {status!r} {text[:300]!r}")


def _paged_after(fetch, start, wanted):
    """Names listed after ``start``, paging by the last name until ``wanted`` shows or the list ends."""
    names, cursor = [], start
    for _ in range(_MAX_PAGES):
        page = fetch(cursor)
        batch = page.get("StreamNames", [])
        names.extend(batch)
        if wanted in batch or not batch or not page.get("HasMoreStreams"):
            break
        cursor = batch[-1]
    return names


def _make_stream(ctx, kinesis, name):
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GET /streams method integrated with Kinesis ListStreams over a POST backend request lists
    the account's streams after the start name its query string maps, as Kinesis itself does.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")
    stem = ctx.unique_name("sim2real-xsvc-klist-")
    first, second = f"{stem}-a", f"{stem}-b"

    _make_stream(ctx, kinesis, first)
    _make_stream(ctx, kinesis, second)
    for name in (first, second):
        kinesis.get_waiter("stream_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    role = f"{stem}-lister"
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
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # ListStreams takes no resource-level scope.
    listing = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="list", PolicyDocument=json.dumps(listing))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="list"), "NoSuchEntity")
    )

    api = ag.create_rest_api(
        name=f"{stem}-api", endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    coll = ag.create_resource(restApiId=api, parentId=root, pathPart="streams")["id"]
    ag.put_method(
        restApiId=api,
        resourceId=coll,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.querystring.after": True},
    )
    ag.put_integration(
        restApiId=api,
        resourceId=coll,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/ListStreams",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": f"'{_AMZ_JSON}'"},
        requestTemplates={"application/json": _LIST_TEMPLATE},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    ag.put_method_response(restApiId=api, resourceId=coll, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api, resourceId=coll, httpMethod="GET", statusCode="200")
    ag.create_deployment(restApiId=api, stageName=_STAGE)
    base = f"{ctx.api_url(api, _STAGE)}/streams"

    served = _paged_after(lambda after: _stage_page(ctx, ag, base, after), first, second)
    assert second in served, f"the stream after {first!r} must be listed, got {len(served)} names"
    assert first not in served, f"the exclusive start name {first!r} must not be listed itself"

    direct = _paged_after(
        lambda after: kinesis.list_streams(ExclusiveStartStreamName=after, Limit=10), first, second
    )
    own_served = [n for n in served if n.startswith(stem)]
    own_direct = [n for n in direct if n.startswith(stem)]
    assert own_served == own_direct == [second], (
        f"of this check's streams only {second!r} follows {first!r}, through the method and in "
        f"Kinesis alike: {own_served!r} vs {own_direct!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

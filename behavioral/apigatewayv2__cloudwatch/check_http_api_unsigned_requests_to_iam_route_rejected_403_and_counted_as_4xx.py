"""http-api-unsigned-requests-to-iam-route-rejected-403-and-counted-as-4xx."""

from __future__ import annotations

import datetime as dt
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-unsigned-requests-to-iam-route-rejected-403-and-counted-as-4xx"
GROUP = "observability"
SERVICES = ["apigatewayv2", "cloudwatch"]

_TAG = {"sim2real": "httpapi-iam-refusal-metrics"}
_UNSIGNED_REQUESTS = 3
_SIGNED_REQUESTS = 2
# Seconds kept clear of a minute boundary on either side of a request.
_EDGE_S = 3
_METRIC_WAIT_S = 420.0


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


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url):
    """(status, body) of one SigV4-signed GET; a transport failure is status None."""
    creds = ctx.client("sts")._get_credentials().get_frozen_credentials()
    request = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    raw = urllib.request.Request(url, method="GET", headers=dict(request.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"transport error: {exc}"


def _bounded(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _until_served(ctx, url):
    """Signed GETs until the fresh route, deployment and role session answer 200."""
    deadline = time.monotonic() + _bounded(ctx, 150.0)
    pause = 1.0
    for _ in range(10):
        status, body = _signed_get(ctx, url)
        if status == 200 or time.monotonic() + pause > deadline:
            return status, body
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    return status, body


def _utc_now():
    return dt.datetime.now(dt.timezone.utc)


def _minute_of(moment):
    return moment.replace(second=0, microsecond=0)


def _next_clear_minute(ctx, after):
    """Wait until a minute later than ``after``'s has run ``_EDGE_S`` seconds; return its start."""
    deadline = time.monotonic() + _bounded(ctx, 130.0)
    while True:
        now = _utc_now()
        if _minute_of(now) > _minute_of(after) and now.second >= _EDGE_S:
            return _minute_of(now)
        if time.monotonic() > deadline:
            raise AssertionError(f"the clock never reached a fresh minute after {after.isoformat()}")
        time.sleep(1.0)


def _unsigned_get(ctx, url):
    """(status, body) of one GET carrying no signature."""
    raw = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, f"transport error: {exc}"


def _stage_sums(cw, api_id, metric, start, end):
    """Per-minute Sums of AWS/ApiGateway ``metric`` for the API's $default stage over [start, end)."""
    points = cw.get_metric_statistics(
        Namespace="AWS/ApiGateway",
        MetricName=metric,
        Dimensions=[{"Name": "ApiId", "Value": api_id}, {"Name": "Stage", "Value": "$default"}],
        StartTime=start,
        EndTime=end,
        Period=60,
        Statistics=["Sum"],
    )["Datapoints"]
    return [p["Sum"] for p in points]


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-metrics.html
@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:metrics",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """An HTTP API route with AWS_IAM authorization refuses unsigned requests with 403 Forbidden,
    and CloudWatch counts each refusal in the stage's 4xx and Count while 5xx publishes a zero.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-metrics.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    agw = ctx.client("apigatewayv2")
    cw = ctx.client("cloudwatch")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-refusal-q-"), tags=_TAG)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    role_name = ctx.unique_name("sim2real-xsvc-refusal-role-")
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
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def _remove_role():
        for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_teardown(_remove_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
            }
        ),
    )

    api = agw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-refusal-api-"), ProtocolType="HTTP", Tags=_TAG
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationSubtype="SQS-SendMessage",
        PayloadFormatVersion="1.0",
        CredentialsArn=role_arn,
        RequestParameters={"QueueUrl": queue_url, "MessageBody": "knock"},
    )["IntegrationId"]
    agw.create_route(
        ApiId=api_id,
        RouteKey="GET /knock",
        Target=f"integrations/{integration_id}",
        AuthorizationType="AWS_IAM",
    )
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAG)
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/knock"

    status, body = _until_served(ctx, url)
    assert status == 200, f"a signed GET /knock must reach the queue, got {status}: {body[:300]!r}"

    # Warm-up answers stay in an earlier minute than every request counted below.
    window_start = _next_clear_minute(ctx, _utc_now())
    for i in range(_UNSIGNED_REQUESTS):
        status, body = _unsigned_get(ctx, url)
        assert (status, body) == (403, '{"message":"Forbidden"}'), (
            f"unsigned request {i + 1} must be refused 403 Forbidden, got {status}: {body[:300]!r}"
        )
    for i in range(_SIGNED_REQUESTS):
        status, body = _signed_get(ctx, url)
        assert status == 200, f"signed request {i + 1} must be served, got {status}: {body[:300]!r}"

    total = float(_UNSIGNED_REQUESTS + _SIGNED_REQUESTS)
    window_end = _utc_now() + dt.timedelta(minutes=3)
    deadline = time.monotonic() + _bounded(ctx, _METRIC_WAIT_S)
    while True:
        refused = sum(_stage_sums(cw, api_id, "4xx", window_start, window_end))
        counted = sum(_stage_sums(cw, api_id, "Count", window_start, window_end))
        errors = _stage_sums(cw, api_id, "5xx", window_start, window_end)
        settled = (refused, counted) == (float(_UNSIGNED_REQUESTS), total) and errors
        if settled or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert refused == float(_UNSIGNED_REQUESTS), (
        f"4xx must count exactly the {_UNSIGNED_REQUESTS} unsigned refusals, got {refused}"
    )
    assert counted == total, (
        f"Count must include the refusals beside the signed requests, {total}, got {counted}"
    )
    assert errors and sum(errors) == 0.0, (
        f"5xx must publish datapoints summing 0 for the window, as a refusal of the caller is no "
        f"server error; got per-minute sums {errors!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

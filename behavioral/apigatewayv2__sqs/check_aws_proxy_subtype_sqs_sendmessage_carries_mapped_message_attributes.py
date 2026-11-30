"""aws-proxy-subtype-sqs-sendmessage-carries-mapped-message-attributes."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-proxy-subtype-sqs-sendmessage-carries-mapped-message-attributes"
GROUP = "invoke"
SERVICES = ['apigatewayv2', 'sqs']

TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
TAGS_KV = [{"Key": k, "Value": v} for k, v in TAGS.items()]

#: Bounded wait for a route, stage or log record to become observable.
_CONVERGE_WAIT_S = 20


def _tolerant(fn, code):
    """Teardown that tolerates exactly the service's own not-found code."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != code:
                raise
    return run_it


def _create_role(ctx, services, actions=()):
    """A role the given service principals assume, with logs (and ``actions``) allowed."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                          Path="/sim2real/", Tags=TAGS_KV)["Role"]["Arn"]

    def _cleanup_role():
        try:
            for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role_name, PolicyName=pn)
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_role)
    statements = [{"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                                  "logs:PutLogEvents"], "Resource": "*"}]
    if actions:
        statements.append({"Effect": "Allow", "Action": list(actions), "Resource": "*"})
    iam.put_role_policy(RoleName=role_name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _create_http_api(ctx, **extra):
    agw = ctx.client("apigatewayv2")
    api_id = agw.create_api(Name=ctx.unique_name("sim2real-behav-httpapi-"), ProtocolType="HTTP",
                            Tags=TAGS, **extra)["ApiId"]
    ctx.on_cleanup(_tolerant(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    return api_id


def _ssl_context(verify):
    """The TLS trust ctx.http_verify names: False -> unverified, a path -> that CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _http(ctx, method, url, body=None, headers=None):
    """(status, lowercased headers, body text) of one request; redirects are followed."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()


def _poll_http(ctx, method, url, want, body=None, headers=None):
    """Repeat the request until it answers ``want`` (route and auto-deploy propagation)."""
    deadline = time.monotonic() + _CONVERGE_WAIT_S
    last = None
    while time.monotonic() < deadline:
        try:
            last = _http(ctx, method, url, body=body, headers=headers)
        except OSError as exc:  # connect warm-up; retried within the budget
            last = (None, {}, repr(exc))
        if last[0] == want:
            return last
        time.sleep(2)
    raise AssertionError(f"{method} {url} never answered {want}; last {last[0]!r}: {last[2][:300]!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An SQS-SendMessage integration that maps MessageAttributes sends the posted body to the
    queue with those attributes on the message."""
    sqs = ctx.client("sqs")
    agw = ctx.client("apigatewayv2")
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-q-"), tags=TAGS)["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=queue_url))
    role_arn = _create_role(ctx, ["apigateway.amazonaws.com"], ["sqs:SendMessage"])
    api_id = _create_http_api(ctx)
    integ = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationSubtype="SQS-SendMessage",
        CredentialsArn=role_arn, PayloadFormatVersion="1.0",
        RequestParameters={"QueueUrl": queue_url, "MessageBody": "$request.body",
                           "MessageAttributes": '{"source": {"DataType": "String", "StringValue": "gw"}}'})
    agw.create_route(ApiId=api_id, RouteKey="POST /send", Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    marker = ctx.unique_name("msg-")
    _poll_http(ctx, "POST", f"{ctx.api_url(api_id, '$default')}/send", 200, body=marker.encode(),
               headers={"Content-Type": "text/plain"})
    deadline = time.monotonic() + _CONVERGE_WAIT_S
    received = []
    while not received and time.monotonic() < deadline:
        received = sqs.receive_message(QueueUrl=queue_url, MessageAttributeNames=["All"],
                                       WaitTimeSeconds=5).get("Messages", [])
    assert [m["Body"] for m in received] == [marker], f"queue holds {[m['Body'] for m in received]!r}"
    attrs = received[0].get("MessageAttributes") or {}
    assert attrs.get("source", {}).get("StringValue") == "gw", f"message attributes: {attrs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""apigw-aws-integration-eventbridge-putevents-delivers-event."""
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-aws-integration-eventbridge-putevents-delivers-event"
GROUP = "cross-service"
SERVICES = ['apigateway', 'events', 'sqs']


def _c(fn, **kw):
    """Call an apigateway op, retrying only its per-account mutation throttle."""
    for attempt in range(10):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(4.0, 0.3 * (2 ** attempt)))
    raise RuntimeError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, except the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rest_api(ctx, **extra):
    """A REST API registered for teardown; returns (api_id, root_resource_id)."""
    ag = ctx.client("apigateway")
    api_id = _c(ag.create_rest_api, name=ctx.unique_name("sim2real-behav-apigw-"),
                tags={"sim2real": CHECK}, **extra)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_rest_api, restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root_id


def _deploy(ctx, api_id, stage, **kw):
    """A deployment into a new stage, the stage registered for teardown; returns the deployment id."""
    ag = ctx.client("apigateway")
    dep = _c(ag.create_deployment, restApiId=api_id, stageName=stage, **kw)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_stage, restApiId=api_id, stageName=stage),
                             "NotFoundException"))
    return dep


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _request(ctx, method, url, headers=None, body=None):
    """One raw HTTP request; returns (status, lowercased headers, body bytes). 4xx/5xx are results."""
    u = urllib.parse.urlsplit(url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    kw = {"context": _ssl_context(ctx.http_verify)} if u.scheme == "https" else {}
    conn = conn_cls(u.netloc, timeout=25, **kw)
    try:
        conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _poll(probe, predicate, description, timeout_s=150.0, interval_s=3.0):
    """Poll probe() until predicate holds (stage/permission propagation); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            last = probe()
        except OSError as exc:
            last = ("connection error", repr(exc))
        else:
            if predicate(last):
                return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _stage_url(ctx, api_id, stage, path):
    return f"{ctx.rest_api_url(api_id, stage)}/{path.lstrip('/')}"


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A POST to a REST method whose AWS integration calls EventBridge PutEvents answers 200 with
    the PutEvents result, and the event reaches an SQS queue a matching rule targets."""
    ag, ev, sqs, iam = ctx.client("apigateway"), ctx.client("events"), ctx.client("sqs"), ctx.client("iam")
    source = ctx.unique_name("sim2real.behav.")
    q_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-q-"))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=q_url), "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-behav-rule-")
    rule_arn = ev.put_rule(Name=rule, EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
        "Resource": q_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    ev.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": q_arn}])
    ctx.on_cleanup(lambda: ev.remove_targets(Rule=rule, Ids=["q"]))
    role_name = ctx.unique_name("sim2real-behav-role-")
    role_arn = iam.create_role(RoleName=role_name, Path="/sim2real/", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
            "Service": "apigateway.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="put", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "events:PutEvents", "Resource": "*"}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="put"))
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
        "Resource": "execute-api:/*",
        "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}}}]})
    api_id, root = _rest_api(ctx, endpointConfiguration={"types": ["REGIONAL"]}, policy=policy)
    _c(ag.put_method, restApiId=api_id, resourceId=root, httpMethod="POST", authorizationType="NONE")
    entry = {"Source": source, "DetailType": "order", "Detail": json.dumps({"orderId": "o-1"}), "EventBusName": "default"}
    _c(ag.put_integration, restApiId=api_id, resourceId=root, httpMethod="POST", type="AWS",
       integrationHttpMethod="POST", uri=f"arn:aws:apigateway:{ctx.region}:events:action/PutEvents",
       credentials=role_arn, passthroughBehavior="NEVER",
       requestParameters={"integration.request.header.X-Amz-Target": "'AWSEvents.PutEvents'",
                          "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
       requestTemplates={"application/json": json.dumps({"Entries": [entry]})})
    _c(ag.put_method_response, restApiId=api_id, resourceId=root, httpMethod="POST", statusCode="200")
    _c(ag.put_integration_response, restApiId=api_id, resourceId=root, httpMethod="POST", statusCode="200",
       responseTemplates={"application/json": "$input.body"})
    _deploy(ctx, api_id, "live")
    url = _stage_url(ctx, api_id, "live", "/")

    def _put_events_accepted(r):
        status, _, resp_body = r
        if status != 200:
            return False
        try:
            parsed = json.loads(resp_body)
        except ValueError:
            return False
        return parsed.get("FailedEntryCount") == 0 and len(parsed.get("Entries", [])) == 1

    status, _, body = _poll(lambda: _request(ctx, "POST", url, {"Content-Type": "application/json"}, b"{}"),
                            _put_events_accepted, f"POST {url} accepted with FailedEntryCount 0")
    result = json.loads(body)
    assert status == 200 and result.get("FailedEntryCount") == 0 and len(result.get("Entries", [])) == 1, \
        f"expected 200 with FailedEntryCount 0, got {status}: {body[:300]!r}"
    msgs = _poll(lambda: sqs.receive_message(QueueUrl=q_url, WaitTimeSeconds=5).get("Messages", []),
                 lambda m: bool(m), "the event reaching the rule's queue", timeout_s=120)
    delivered = json.loads(msgs[0]["Body"])
    assert delivered["source"] == source and delivered["detail"] == {"orderId": "o-1"}, f"delivered {delivered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

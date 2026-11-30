"""api-destination-target-resolves-json-path-path-header-and-query-values."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-destination-target-resolves-json-path-path-header-and-query-values"
GROUP = "api-destinations"
SERVICES = ['events', 'lambda', 'sqs']

_DELIVERY_BUDGET_S = 45.0
_DETAIL = {"orderId": "o-42", "tenant": "acme", "region": "eu"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, prefix: str) -> tuple[str, str]:
    """(url, arn) of a new queue that EventBridge in this account may send to."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})})
    return url, arn


def _rule(ctx, events, pattern: dict) -> tuple[str, str]:
    """(name, arn) of a new default-bus rule; its cleanup removes its targets first."""
    name = ctx.unique_name("sim2real-behav-rule-")
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]

    def _delete() -> None:
        ids = [t["Id"] for t in events.list_targets_by_rule(Rule=name)["Targets"]]
        if ids:
            events.remove_targets(Rule=name, Ids=ids)
        events.delete_rule(Name=name)

    ctx.on_cleanup(_teardown(_delete, "ResourceNotFoundException"))
    return name, arn

_HANDLER = '''
import hmac
import json
import os

import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    presented = (event.get("headers") or {}).get("x-api-key", "")
    if not hmac.compare_digest(presented, os.environ["API_KEY"]):
        return {"statusCode": 401, "body": ""}
    _sqs.send_message(QueueUrl=os.environ["CAPTURE_URL"], MessageBody=json.dumps({
        "path": event.get("rawPath"), "query": event.get("rawQueryString") or "",
        "headers": event.get("headers") or {}, "body": event.get("body")}))
    return {"statusCode": 200, "body": ""}
'''


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        zf.writestr(info, _HANDLER)
    return buf.getvalue()


def _role(ctx, principal: str, actions: list[str], resource) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"),
                             "NoSuchEntity"))
    return arn


def _capturing_endpoint(ctx, api_key: str) -> tuple[str, str]:
    """(function URL without trailing slash, capture queue URL): each request bearing ``api_key``
    in x-api-key lands in the queue; any other request is answered 401."""
    lam = ctx.client("lambda")
    capture_url, capture_arn = _queue(ctx, "sim2real-behav-cap-")
    role_arn = _role(ctx, "lambda.amazonaws.com", ["sqs:SendMessage"], capture_arn)
    fn = ctx.unique_name("sim2real-behav-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn}"))
    deadline = time.monotonic() + 90
    while True:
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip_handler()}, Timeout=10,
                Environment={"Variables": {"CAPTURE_URL": capture_url, "API_KEY": api_key}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created execution role is not yet assumable by Lambda; nothing to poll.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    url = lam.create_function_url_config(FunctionName=fn, AuthType="NONE")["FunctionUrl"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="url", Action="lambda:InvokeFunctionUrl",
                       Principal="*", FunctionUrlAuthType="NONE")
    lam.add_permission(FunctionName=fn, StatementId="invoke", Action="lambda:InvokeFunction",
                       Principal="*", InvokedViaFunctionUrl=True)
    return url.rstrip("/"), capture_url


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _destination(ctx, events, endpoint: str, api_key: str) -> str:
    """ARN of an API destination on a new API-key connection, once the connection is AUTHORIZED."""
    conn = ctx.unique_name("sim2real-behav-conn-")
    conn_arn = events.create_connection(Name=conn, AuthorizationType="API_KEY", AuthParameters={
        "ApiKeyAuthParameters": {"ApiKeyName": "x-api-key", "ApiKeyValue": api_key}})["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=conn), "ResourceNotFoundException"))
    deadline = time.monotonic() + 90
    while (state := events.describe_connection(Name=conn)["ConnectionState"]) != "AUTHORIZED":
        assert time.monotonic() < deadline, f"the connection is {state!r}, never AUTHORIZED"
        time.sleep(3)
    dest = ctx.unique_name("sim2real-behav-dest-")
    arn = events.create_api_destination(Name=dest, ConnectionArn=conn_arn, InvocationEndpoint=endpoint,
                                        HttpMethod="POST")["ApiDestinationArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_api_destination(Name=dest), "ResourceNotFoundException"))
    return arn


def _deliver_until(ctx, events, capture_url: str, source: str, marker: str, *, budget_s: float) -> dict:
    """The first captured request whose body names ``marker``; republishes while a new role propagates."""
    deadline = time.monotonic() + budget_s
    sqs = ctx.client("sqs")
    while time.monotonic() < deadline:
        put = events.put_events(Entries=[{"Source": source, "DetailType": "sim2real-apidest",
                                          "Detail": json.dumps({"marker": marker, **_DETAIL})}])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused the entry: {put['Entries']!r}"
        round_end = time.monotonic() + 20
        while time.monotonic() < round_end:
            for msg in sqs.receive_message(QueueUrl=capture_url, MaxNumberOfMessages=10,
                                           WaitTimeSeconds=2).get("Messages", []):
                sqs.delete_message(QueueUrl=capture_url, ReceiptHandle=msg["ReceiptHandle"])
                req = json.loads(msg["Body"])
                if marker in (req.get("body") or ""):
                    return req
    raise AssertionError(f"no request carrying {marker!r} reached the API destination within {budget_s}s")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An API destination target's path, header and query values written as JSON paths are filled
    from the matched event at invocation time, not sent as the literal path text.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html
    """

    events = ctx.client("events")
    api_key = secrets.token_hex(16)
    base, capture_url = _capturing_endpoint(ctx, api_key)
    role_arn = _role(ctx, "events.amazonaws.com", ["events:InvokeApiDestination"],
                     f"arn:aws:events:{ctx.region}:{ctx.account}:api-destination/*")
    source = ctx.unique_name("sim2real.apidest.")
    dest = _destination(ctx, events, base + "/orders/*", api_key)
    rule, _ = _rule(ctx, events, {"source": [source]})
    marker = ctx.unique_name("m-")

    put = events.put_targets(Rule=rule, Targets=[{"Id": "dest", "Arn": dest, "RoleArn": role_arn,
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}, "HttpParameters": {
        "PathParameterValues": ["$.detail.orderId"], "HeaderParameters": {"x-tenant": "$.detail.tenant"},
        "QueryStringParameters": {"region": "$.detail.region"}}}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    req = _deliver_until(ctx, events, capture_url, source, marker, budget_s=_DELIVERY_BUDGET_S)
    assert req["path"] == f"/orders/{_DETAIL['orderId']}", (
        f"the request path was {req['path']!r}; PathParameterValues $.detail.orderId must resolve to "
        f"{_DETAIL['orderId']!r}"
    )
    assert req["headers"].get("x-tenant") == _DETAIL["tenant"], (
        f"header x-tenant was {req['headers'].get('x-tenant')!r}, expected {_DETAIL['tenant']!r} from $.detail.tenant"
    )
    assert req["query"] == f"region={_DETAIL['region']}", (
        f"the query string was {req['query']!r}, expected region={_DETAIL['region']} from $.detail.region"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""connection-shared-by-api-destination-and-http-task-carries-its-update-to-both."""
from __future__ import annotations

import io
import json
import secrets
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-shared-by-api-destination-and-http-task-carries-its-update-to-both"
GROUP = "http-task-connection-reuse"
SERVICES = ["events", "stepfunctions"]

_BUDGET_S = 900.0
_STAGE = "live"
_STAGE_FORBIDDEN = 'ApiDestination returned HTTP status 403 with payload: {"message":"Forbidden"}'

# The echo records each request it is handed on the queue, then answers with the same record.
_ECHO_SOURCE = """
import hmac
import json
import os

import boto3

_SQS = boto3.client("sqs")


def handler(event, context):
    multi = {}
    for name, values in (event.get("multiValueHeaders") or {}).items():
        multi[name.lower()] = values
    presented = multi.pop("x-api-key", [""])
    expected = os.environ["ISSUED_KEY"].encode()
    seen = {
        "method": event.get("httpMethod"),
        "headers": multi,
        "query": event.get("multiValueQueryStringParameters") or {},
        "body": event.get("body"),
        "keyMatches": [hmac.compare_digest(v.encode(), expected) for v in presented],
    }
    _SQS.send_message(QueueUrl=os.environ["RECORD_QUEUE"], MessageBody=json.dumps(seen))
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(seen)}
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _wait_s(ctx, cap):
    """A wait no longer than ``cap`` and no longer than the check has left, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 45.0))


def _poll(read, done, *, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _service_role(ctx, principal, policy):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _record_queue(ctx):
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-seen-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _drain(ctx, queue_url):
    """Every request record waiting on the queue, deleted as it is read."""
    sqs = ctx.client("sqs")
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    records = []
    for msg in got.get("Messages", []):
        records.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return records


def _echo_function(ctx, key_value, queue_url, queue_arn):
    """A function that may only write to the record queue; it records and answers each request."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]})
    name = ctx.unique_name("sim2real-xsvc-echo-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("echo.py", _ECHO_SOURCE)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="echo.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
                Environment={"Variables": {"RECORD_QUEUE": queue_url, "ISSUED_KEY": key_value}},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _poll(lambda: lam.get_function(FunctionName=name)["Configuration"]["State"],
          lambda s: s == "Active", budget_s=_wait_s(ctx, 120.0), what="function Active")
    return name, arn


def _keyed_api(ctx, fn_name, fn_arn, key_value):
    """A REST API stage whose one route requires API key ``key_value`` and proxies to the echo
    function. Returns the route URL.
    """
    apigw = ctx.client("apigateway")
    lam = ctx.client("lambda")
    partition = fn_arn.split(":")[1]
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-api-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_rest_api_teardown(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="inbox")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res_id, httpMethod="ANY",
                     authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="ANY", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
            f"{fn_arn}/invocations",
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="stage-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/inbox",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    key_id = apigw.create_api_key(name=ctx.unique_name("sim2real-xsvc-key-"), enabled=True,
                                  value=key_value, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-xsvc-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}], tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_usage_plan_teardown(apigw, plan_id, api_id))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
    return ctx.api_url(api_id, _STAGE) + "/inbox"


def _rest_api_teardown(apigw, api_id):
    def undo():
        # DeleteRestApi is rate limited per account; wait out a throttle a bounded number of times.
        for attempt in range(6):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 5:
                    raise
                time.sleep(5.0 * (attempt + 1))

    return undo


def _usage_plan_teardown(apigw, plan_id, api_id):
    def undo():
        try:
            apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
                {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
            apigw.delete_usage_plan(usagePlanId=plan_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _connection(ctx, key_value, http_parameters):
    events = ctx.client("events")
    name = ctx.unique_name("sim2real-xsvc-conn-")
    arn = events.create_connection(
        Name=name, AuthorizationType="API_KEY",
        AuthParameters={
            "ApiKeyAuthParameters": {"ApiKeyName": "x-api-key", "ApiKeyValue": key_value},
            "InvocationHttpParameters": http_parameters,
        },
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=name),
                             "ResourceNotFoundException"))
    state = _poll(lambda: events.describe_connection(Name=name)["ConnectionState"],
                  lambda s: s not in ("CREATING", "AUTHORIZING"),
                  budget_s=_wait_s(ctx, 90.0), what="connection settled")
    assert state == "AUTHORIZED", f"an API key connection should settle AUTHORIZED, got {state!r}"
    return name, arn


def _http_task_role(ctx, conn_name, conn_arn, machine_name):
    partition = conn_arn.split(":")[1]
    return _service_role(ctx, "states.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:InvokeHTTPEndpoint",
         "Resource": f"arn:{partition}:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"},
        {"Effect": "Allow", "Action": "events:RetrieveConnectionCredentials", "Resource": conn_arn},
        {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue",
                                       "secretsmanager:DescribeSecret"],
         "Resource": f"arn:{partition}:secretsmanager:{ctx.region}:{ctx.account}:secret:"
                     f"events!connection/{conn_name}/*"},
    ]})


def _state_machine(ctx, name, role_arn, definition):
    sfn = ctx.client("stepfunctions")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role whose trust policy has not propagated yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _run(ctx, machine_arn, execution_input):
    """Run once to its end; re-run only while Step Functions cannot yet assume the new role."""
    sfn = ctx.client("stepfunctions")
    for attempt in range(8):
        exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                       input=json.dumps(execution_input))["executionArn"]
        desc = _poll(lambda a=exec_arn: sfn.describe_execution(executionArn=a),
                     lambda d: d["status"] != "RUNNING", budget_s=_wait_s(ctx, _BUDGET_S / 2),
                     what="execution finished")
        if "is not authorized to assume" not in (desc.get("cause") or "") or attempt == 7:
            return desc
        time.sleep(min(3.0 * 1.5 ** attempt, 20.0))


def _api_destination_route(ctx, conn_arn, url, dlq_url, dlq_arn):
    """A bus whose one rule sends matching events to an API destination on the connection.

    An event the destination cannot deliver lands on the rule's dead-letter queue.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-rule-")
    events.put_rule(Name=rule, EventBusName=bus,
                    EventPattern=json.dumps({"source": ["app.orders"]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    rule_arn = events.describe_rule(Name=rule, EventBusName=bus)["Arn"]
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": dlq_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    dest = ctx.unique_name("sim2real-xsvc-dest-")
    dest_arn = events.create_api_destination(
        Name=dest, ConnectionArn=conn_arn, InvocationEndpoint=url, HttpMethod="POST",
        InvocationRateLimitPerSecond=1,
    )["ApiDestinationArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_api_destination(Name=dest),
                             "ResourceNotFoundException"))
    _poll(lambda: events.describe_api_destination(Name=dest)["ApiDestinationState"],
          lambda s: s == "ACTIVE", budget_s=_wait_s(ctx, 60.0), what="API destination ACTIVE")
    role_arn = _service_role(ctx, "events.amazonaws.com", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:InvokeApiDestination", "Resource": dest_arn}]})
    failed = events.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "api", "Arn": dest_arn, "RoleArn": role_arn,
         "DeadLetterConfig": {"Arn": dlq_arn}}])["FailedEntryCount"]
    assert failed == 0, f"the API destination target should attach; {failed} entries failed"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["api"]),
        "ResourceNotFoundException"))
    return bus


def _outcome(ctx, queue_url, dlq_url, pending, nonce, *, budget_s):
    """The API's records of ``nonce``, or the dead-letter reasons for an event never delivered.

    Records of other nonces stay in ``pending``.
    """
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + budget_s
    while True:
        pending.extend(_drain(ctx, queue_url))
        hits = [r for r in pending if nonce in (r.get("body") or "")]
        if hits:
            return hits, []
        if dlq_url is not None:
            got = sqs.receive_message(QueueUrl=dlq_url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                                      MessageAttributeNames=["All"])
            dead = []
            for msg in got.get("Messages", []):
                sqs.delete_message(QueueUrl=dlq_url, ReceiptHandle=msg["ReceiptHandle"])
                if nonce in msg["Body"]:
                    attrs = msg.get("MessageAttributes", {})
                    dead.append(attrs.get("ERROR_MESSAGE", {}).get("StringValue"))
            if dead:
                return [], dead
        if time.monotonic() > deadline:
            raise AssertionError(f"no request carrying the nonce reached the API in {budget_s:.0f}s")


def _edition(record):
    return record["headers"].get("x-edition")



@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One API-key connection serves both an API destination and an HTTP Task calling the same API:
    both send its key and header, and an UpdateConnection reaches the API through both.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-target-connection.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    events = ctx.client("events")
    queue_url, queue_arn = _record_queue(ctx)
    key_value = secrets.token_hex(24)
    fn_name, fn_arn = _echo_function(ctx, key_value, queue_url, queue_arn)
    url = _keyed_api(ctx, fn_name, fn_arn, key_value)
    first, second = f"e1-{uuid.uuid4().hex[:16]}", f"e2-{uuid.uuid4().hex[:16]}"

    def editioned(value):
        return {"HeaderParameters": [{"Key": "x-edition", "Value": value, "IsValueSecret": False}]}

    conn_name, conn_arn = _connection(ctx, key_value, editioned(first))
    dlq_url, dlq_arn = _record_queue(ctx)
    bus = _api_destination_route(ctx, conn_arn, url, dlq_url, dlq_arn)
    machine_name = ctx.unique_name("sim2real-xsvc-sm-")
    role_arn = _http_task_role(ctx, conn_name, conn_arn, machine_name)
    machine_arn = _state_machine(ctx, machine_name, role_arn, {
        "StartAt": "Call",
        "States": {"Call": {
            "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
            "Parameters": {
                "ApiEndpoint": url, "Method": "POST",
                "Authentication": {"ConnectionArn": conn_arn},
                "RequestBody": {"ref.$": "$.ref"},
            },
            # A new usage plan key and a new role policy take a moment to apply.
            "Retry": [{"ErrorEquals": ["States.Http.StatusCode.403",
                                       "Events.ConnectionResource.AccessDenied"],
                       "IntervalSeconds": 2, "MaxAttempts": 10, "BackoffRate": 1.5}],
            "End": True,
        }},
    })
    pending = []

    def through_task():
        nonce = uuid.uuid4().hex
        desc = _run(ctx, machine_arn, {"ref": nonce})
        assert desc["status"] == "SUCCEEDED", (
            f"the HTTP Task should reach the API; status {desc['status']!r}, "
            f"error {desc.get('error')!r}, cause {desc.get('cause')!r}"
        )
        hits, _ = _outcome(ctx, queue_url, None, pending, nonce, budget_s=_wait_s(ctx, 60.0))
        return hits

    def through_destination():
        for attempt in range(6):
            nonce = uuid.uuid4().hex
            put = events.put_events(Entries=[{"EventBusName": bus, "Source": "app.orders",
                                              "DetailType": "OrderPlaced",
                                              "Detail": json.dumps({"ref": nonce})}])
            assert put["FailedEntryCount"] == 0, f"PutEvents refused the event: {put['Entries']!r}"
            hits, dead = _outcome(ctx, queue_url, dlq_url, pending, nonce,
                                  budget_s=_wait_s(ctx, 120.0))
            if hits:
                return hits
            # A new usage plan key can still be refused by part of the stage; nothing else is.
            assert dead == [_STAGE_FORBIDDEN], f"the event was dead-lettered: {dead!r}"
            assert attempt < 5, f"the stage kept refusing the connection's key: {dead!r}"
            time.sleep(min(2.0 * 2.0 ** attempt, 30.0))
        raise AssertionError("the event was never delivered")

    for leg, send in (("HTTP Task", through_task), ("API destination", through_destination)):
        hits = send()
        assert all(r["keyMatches"] == [True] for r in hits), (
            f"through the {leg} the API should receive the connection's API key once; "
            f"matches {[r['keyMatches'] for r in hits]!r}"
        )
        assert {json.dumps(_edition(r)) for r in hits} == {json.dumps([first])}, (
            f"through the {leg} the API should see the connection's header {first!r}; "
            f"it saw {[_edition(r) for r in hits]!r}"
        )

    events.update_connection(Name=conn_name, AuthorizationType="API_KEY",
                             AuthParameters={
                                 "ApiKeyAuthParameters": {"ApiKeyName": "x-api-key",
                                                          "ApiKeyValue": key_value},
                                 "InvocationHttpParameters": editioned(second)})
    state = _poll(lambda: events.describe_connection(Name=conn_name)["ConnectionState"],
                  lambda s: s not in ("UPDATING", "AUTHORIZING"),
                  budget_s=_wait_s(ctx, 90.0), what="connection settled after update")
    assert state == "AUTHORIZED", f"the updated connection should be AUTHORIZED, got {state!r}"

    for leg, send in (("HTTP Task", through_task), ("API destination", through_destination)):
        # Each sender may hold the previous credentials briefly; it must converge on the update.
        for attempt in range(8):
            editions = [_edition(r) for r in send()]
            assert all(e in ([first], [second]) for e in editions), (
                f"through the {leg} the header should be one of the connection's two values; "
                f"the API saw {editions!r}"
            )
            if [second] in editions:
                break
            assert attempt < 7, (
                f"through the {leg} the API still saw {first!r} after the connection was updated "
                f"to {second!r}"
            )
            time.sleep(min(2.0 * 2.0 ** attempt, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

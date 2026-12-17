"""pipes-api-destination-target-receives-the-input-template-output-not-the-record."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-api-destination-target-receives-the-input-template-output-not-the-record"
GROUP = "data-plane"
SERVICES = ["events", "pipes"]

_LABEL = {"sim2real": CHECK}
_NOT_A_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_STAGE = "live"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# Turns the posted JSON body into an SQS SendMessage form whose message body is that JSON.
_TO_FORM = "Action=SendMessage&MessageBody=$util.urlEncode($input.body)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it fully matches ``pattern``, so a captured id is graded where it is read."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} {value!r} does not match {pattern!r}"
    return value


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _role(ctx, stem: str, principal: str, statements: list[dict]) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name(stem)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _shaped(arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", "Role Arn")
    doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"), "NoSuchEntity"))
    return arn


def _queue(ctx, stem: str) -> tuple[str, str, str]:
    sqs = ctx.client("sqs")
    name = ctx.unique_name(stem)
    url = sqs.create_queue(QueueName=name, tags=dict(_LABEL))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NOT_A_QUEUE))
    _shaped(url, rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", "QueueUrl")
    arn = _shaped(
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"],
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
        "QueueArn",
    )
    return name, url, arn


def _intake_stage(ctx, inbox: str, inbox_arn: str, key_value: str) -> str:
    """A REST stage whose POST /intake needs an API key and writes the request body to ``inbox``."""
    ag = ctx.client("apigateway")
    writer = _role(
        ctx,
        "sim2real-xsvc-apid-gw-",
        "apigateway.amazonaws.com",
        [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": inbox_arn}],
    )
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-apid-api-"), endpointConfiguration={"types": ["REGIONAL"]}, tags=_LABEL
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    _shaped(api_id, r"[a-z0-9]{10}", "REST API id")
    root = _shaped(
        next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"),
        r"[a-z0-9]{10}",
        "root resource id",
    )
    leaf = _shaped(
        ag.create_resource(restApiId=api_id, parentId=root, pathPart="intake")["id"], r"[a-z0-9]{6}", "resource id"
    )
    ag.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", authorizationType="NONE", apiKeyRequired=True
    )
    for attempt in range(10):
        try:
            ag.put_integration(
                restApiId=api_id,
                resourceId=leaf,
                httpMethod="POST",
                type="AWS",
                integrationHttpMethod="POST",
                credentials=writer,
                uri=f"arn:aws:apigateway:{ctx.region}:sqs:path/{ctx.account}/{inbox}",
                requestParameters={
                    "integration.request.header.Content-Type": "'application/x-www-form-urlencoded'"
                },
                requestTemplates={"application/json": _TO_FORM},
                passthroughBehavior="NEVER",
            )
            break
        except ClientError as exc:
            # A just-created role is not yet passable; IAM exposes nothing to poll.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="200")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    plan = ag.create_usage_plan(
        name=ctx.unique_name("sim2real-xsvc-apid-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}],
        tags=_LABEL,
    )["id"]

    def drop_plan() -> None:
        ag.update_usage_plan(
            usagePlanId=plan, patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}]
        )
        ag.delete_usage_plan(usagePlanId=plan)

    ctx.on_cleanup(_teardown(drop_plan, "NotFoundException"))
    _shaped(plan, r"[a-z0-9]{6}", "usage plan id")
    key_id = ag.create_api_key(
        name=ctx.unique_name("sim2real-xsvc-apid-key-"), enabled=True, value=key_value, tags=_LABEL
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))
    _shaped(key_id, r"[a-z0-9]{10}", "API key id")
    ag.create_usage_plan_key(usagePlanId=plan, keyId=key_id, keyType="API_KEY")
    return f"{ctx.api_url(api_id, _STAGE)}/intake"


def _post(ctx, url: str, body: dict, key: str | None) -> int | None:
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["x-api-key"] = key
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except OSError:
        return None


def _remove_pipe(ctx, name: str) -> None:
    """Delete the pipe and wait until it no longer describes, so what it uses outlives it."""
    pipes = ctx.client("pipes")
    deadline = time.monotonic() + _cap(ctx, 240.0)
    attempts = 0
    while True:
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            attempts += 1
            if code != "ConflictException" or attempts >= 10 or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempts, 10.0))
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} still described after DeletePipe")


def _start_pipe(ctx, **kwargs) -> None:
    """CreatePipe, retrying only while the new role is not yet assumable, then wait for RUNNING."""
    pipes = ctx.client("pipes")
    name = kwargs["Name"]
    for attempt in range(10):
        try:
            pipes.create_pipe(**kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(lambda: _remove_pipe(ctx, name))
    deadline = time.monotonic() + _cap(ctx, 240.0)
    state = None
    while time.monotonic() < deadline:
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        if state == "RUNNING":
            return
        assert state in ("CREATING", "STARTING"), f"pipe {name!r} went to {state!r} instead of RUNNING"
        time.sleep(2)
    raise AssertionError(f"pipe {name!r} never reached RUNNING; last state {state!r}")


def _inbox_bodies(ctx, url: str, markers: set[str], budget_s: float) -> dict[str, object]:
    """Receive from ``url`` until a JSON body naming every marker arrived; bodies keyed by marker."""
    sqs = ctx.client("sqs")
    found: dict[str, object] = {}
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while time.monotonic() < deadline and set(found) != markers:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        ):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            for marker in markers:
                if marker in msg["Body"]:
                    found.setdefault(marker, json.loads(msg["Body"]))
    assert set(found) == markers, f"the API received bodies for {sorted(found)!r}, expected {sorted(markers)!r}"
    return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An API destination target posts the pipe's InputTemplate output as the request body, while a
    twin pipe with no template posts the whole source record, so the template shapes what the API gets.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    inbox, inbox_url, inbox_arn = _queue(ctx, "sim2real-xsvc-apid-inbox-")
    key_value = uuid.uuid4().hex + uuid.uuid4().hex
    endpoint = _intake_stage(ctx, inbox, inbox_arn, key_value)

    ready = uuid.uuid4().hex
    status = None
    for attempt in range(10):
        status = _post(ctx, endpoint, {"probe": ready}, key_value)
        if status == 200:
            break
        # A new key and usage plan answer 403 until they take effect; nothing reports it.
        assert status in (403, None), f"the stage answered {status!r} to a keyed request"
        time.sleep(min(3.0 * (attempt + 1), 15.0))
    assert status == 200, f"the keyed request never succeeded; last status {status!r}"
    keyless = _post(ctx, endpoint, {"probe": "keyless"}, None)
    assert keyless == 403, f"the stage answered {keyless!r} to a request without its key"
    _inbox_bodies(ctx, inbox_url, {ready}, 60.0)

    conn = ctx.unique_name("sim2real-xsvc-apid-conn-")
    conn_arn = events.create_connection(
        Name=conn,
        AuthorizationType="API_KEY",
        AuthParameters={"ApiKeyAuthParameters": {"ApiKeyName": "x-api-key", "ApiKeyValue": key_value}},
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=conn), "ResourceNotFoundException"))
    _shaped(
        conn_arn,
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:connection/{re.escape(conn)}/{_UUID}",
        "ConnectionArn",
    )
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while events.describe_connection(Name=conn)["ConnectionState"] != "AUTHORIZED":
        assert time.monotonic() < deadline, "the connection never became AUTHORIZED"
        time.sleep(2)
    dest = ctx.unique_name("sim2real-xsvc-apid-dest-")
    dest_arn = events.create_api_destination(
        Name=dest, ConnectionArn=conn_arn, InvocationEndpoint=endpoint, HttpMethod="POST"
    )["ApiDestinationArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_api_destination(Name=dest), "ResourceNotFoundException"))
    _shaped(
        dest_arn,
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:api-destination/{re.escape(dest)}/{_UUID}",
        "ApiDestinationArn",
    )

    _, shaped_url, shaped_arn = _queue(ctx, "sim2real-xsvc-apid-shaped-")
    _, raw_url, raw_arn = _queue(ctx, "sim2real-xsvc-apid-raw-")
    pipe_role = _role(
        ctx,
        "sim2real-xsvc-apid-pipe-",
        "pipes.amazonaws.com",
        [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": [shaped_arn, raw_arn],
            },
            {"Effect": "Allow", "Action": "events:InvokeApiDestination", "Resource": dest_arn},
        ],
    )
    template = '{"orderRef": "<$.body.ref>", "units": <$.body.qty>, "via": "pipe"}'
    shaped = ctx.unique_name("sim2real-xsvc-apid-tpl-")
    raw = ctx.unique_name("sim2real-xsvc-apid-bare-")
    for name, source, params in (
        (shaped, shaped_arn, {"InputTemplate": template}),
        (raw, raw_arn, {}),
    ):
        _start_pipe(
            ctx,
            Name=name,
            RoleArn=pipe_role,
            Source=source,
            SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
            Target=dest_arn,
            TargetParameters=params,
            DesiredState="RUNNING",
            Tags=dict(_LABEL),
        )

    shaped_ref, raw_ref = uuid.uuid4().hex, uuid.uuid4().hex
    sqs.send_message(QueueUrl=shaped_url, MessageBody=json.dumps({"ref": shaped_ref, "qty": 3, "note": "drop"}))
    raw_body = json.dumps({"ref": raw_ref, "qty": 5})
    raw_id = _shaped(sqs.send_message(QueueUrl=raw_url, MessageBody=raw_body)["MessageId"], _UUID, "MessageId")

    got = _inbox_bodies(ctx, inbox_url, {shaped_ref, raw_ref}, 180.0)
    expected = {"orderRef": shaped_ref, "units": 3, "via": "pipe"}
    assert got[shaped_ref] == expected, f"the templated pipe posted {got[shaped_ref]!r}, expected {expected!r}"
    record = got[raw_ref]
    assert isinstance(record, dict), f"the untemplated pipe posted {record!r}, not the record object"
    assert record.get("body") == raw_body, f"the posted record's body {record.get('body')!r} != {raw_body!r}"
    assert record.get("messageId") == raw_id, "the posted record's messageId is not the id SendMessage returned"
    assert record.get("eventSourceARN") == raw_arn, "the posted record's eventSourceARN is not its source queue"

    _remove_pipe(ctx, shaped)
    _remove_pipe(ctx, raw)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

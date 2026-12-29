"""event-api-second-lambda-authorizer-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-second-lambda-authorizer-rejected"
GROUP = "event-api-authorization"
SERVICES = ["appsync", "lambda"]

# Allows every caller that presents a token.
_HANDLER = """
def handler(event, context):
    return {"isAuthorized": bool(event.get("authorizationToken"))}
"""
_DUPLICATE = "Event API configuration contains a duplicate auth type."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_seconds(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60))


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("gate.py", source)
    return buf.getvalue()


def _authorizer_role(ctx, iam) -> str:
    """A role Lambda may assume, holding no permissions; returns its ARN."""
    name = ctx.unique_name("sim2real-evtwo-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    want = rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}"
    assert re.fullmatch(want, arn), f"the role ARN reads {arn!r}"
    return arn


def _authorizer(ctx, lam, role_arn: str) -> tuple[str, str]:
    """An authorizer function under ``role_arn``: (name, ARN)."""
    name = ctx.unique_name("sim2real-evtwo-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="gate.handler",
                Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role IAM has not yet propagated to it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    want = rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}"
    assert re.fullmatch(want, arn), f"the function ARN reads {arn!r}"
    return name, arn


def _lambda_provider(arn: str) -> dict:
    return {
        "authType": "AWS_LAMBDA",
        "lambdaAuthorizerConfig": {"authorizerUri": arn, "authorizerResultTtlInSeconds": 0},
    }


def _event_config(*lambda_arns: str) -> dict:
    modes = [{"authType": "API_KEY"}]
    return {
        "authProviders": [{"authType": "API_KEY"}] + [_lambda_provider(a) for a in lambda_arns],
        "connectionAuthModes": modes,
        "defaultPublishAuthModes": modes + [{"authType": "AWS_LAMBDA"}],
        "defaultSubscribeAuthModes": modes,
    }


def _refused_create(ctx, appsync, name: str, config: dict) -> tuple[str, str]:
    """(code, message) of a refused CreateApi; an accepted one is deleted and fails the check."""
    try:
        made = appsync.create_api(name=name, eventConfig=config, tags={"sim2real": CHECK})["api"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(
        _teardown(lambda a=made["apiId"]: appsync.delete_api(apiId=a), "NotFoundException")
    )
    raise AssertionError(f"an Event API with two Lambda authorizers was created: {made!r}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _api_names(appsync) -> set[str]:
    names: set[str] = set()
    for page in appsync.get_paginator("list_apis").paginate():
        names.update(a["name"] for a in page.get("apis", []))
    return names


def _lambda_uris(api: dict) -> list[str]:
    return [
        p["lambdaAuthorizerConfig"]["authorizerUri"]
        for p in api["eventConfig"]["authProviders"]
        if p["authType"] == "AWS_LAMBDA"
    ]


def _publish_until_accepted(ctx, host: str, token: str, channel: str, event: str) -> dict:
    """Publish with ``token`` until the API answers 200 with the event accepted."""
    url, route = ctx.endpoint_route(host)
    deadline = time.monotonic() + _wait_seconds(ctx, 120)
    body: dict = {}
    while True:
        reply = requests.post(
            url + "/event",
            json={"channel": channel, "events": [json.dumps(event)]},
            headers={"Authorization": token, **route},
            verify=ctx.http_verify,
            timeout=20,
        )
        try:
            decoded = reply.json()
        except ValueError:
            decoded = {"text": reply.text[:300]}
        body = {"status": reply.status_code, "body": decoded}
        if reply.status_code == 200 and len(decoded.get("successful") or []) == 1:
            return body
        assert time.monotonic() < deadline, f"the token publish was never accepted: {body!r}"
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An Event API takes one AWS_LAMBDA authorizer: CreateApi and UpdateApi naming a second
    are refused with BadRequestException as a duplicate auth type, no API is made, and the
    first authorizer still admits a token publish.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    appsync = ctx.client("appsync")

    role_arn = _authorizer_role(ctx, iam)
    first_name, first_arn = _authorizer(ctx, lam, role_arn)
    _, second_arn = _authorizer(ctx, lam, role_arn)

    refused_name = ctx.unique_name("sim2real-evtwo-")
    got = _refused_create(ctx, appsync, refused_name, _event_config(first_arn, second_arn))
    assert got == ("BadRequestException", _DUPLICATE), (
        f"CreateApi with two Lambda authorizers was answered {got!r}"
    )
    assert refused_name not in _api_names(appsync), "the refused Event API is listed"

    kept_name = ctx.unique_name("sim2real-evtwo-")
    api = appsync.create_api(
        name=kept_name, eventConfig=_event_config(first_arn), tags={"sim2real": CHECK}
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: appsync.delete_api(apiId=a), "NotFoundException"))
    assert re.fullmatch(r"[0-9a-z]{26}", api_id), f"the API id reads {api_id!r}"
    api_arn = api["apiArn"]
    want = rf"arn:[^:]+:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/{api_id}"
    assert re.fullmatch(want, api_arn), f"the API ARN reads {api_arn!r}"
    host = api["dns"]["HTTP"]
    want = rf"[0-9a-z]{{26}}\.appsync-api\.{re.escape(ctx.region)}\.[^/]+"
    assert re.fullmatch(want, host), f"the HTTP DNS name reads {host!r}"
    assert _lambda_uris(api) == [first_arn], f"the API holds Lambda authorizers {api!r}"
    lam.add_permission(
        FunctionName=first_name,
        StatementId="appsync-event-api-" + uuid.uuid4().hex[:8],
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api_arn,
    )
    namespace = "two" + uuid.uuid4().hex[:10]
    appsync.create_channel_namespace(apiId=api_id, name=namespace)
    token = "tok-" + uuid.uuid4().hex
    _publish_until_accepted(ctx, host, token, f"/{namespace}/before", "before")

    got = _refusal(
        lambda: appsync.update_api(
            apiId=api_id, name=kept_name, eventConfig=_event_config(first_arn, second_arn)
        )
    )
    assert got == ("BadRequestException", _DUPLICATE), (
        f"UpdateApi adding a second Lambda authorizer was answered {got!r}"
    )
    after = appsync.get_api(apiId=api_id)["api"]
    assert _lambda_uris(after) == [first_arn], (
        f"after the refused update the API holds Lambda authorizers {_lambda_uris(after)!r}"
    )
    _publish_until_accepted(ctx, host, token, f"/{namespace}/after", "after")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

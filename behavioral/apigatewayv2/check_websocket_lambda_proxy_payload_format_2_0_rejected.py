"""websocket-lambda-proxy-payload-format-2-0-rejected."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-lambda-proxy-payload-format-2-0-rejected"
GROUP = "validation"
SERVICES = ["apigatewayv2", "iam", "lambda"]

_MARK = {"sim2real": CHECK}
_HANDLER = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"


def _refusal(fn):
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message"),
        )
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _function(ctx, name):
    """A function of the check's own, its role allowed only to write its own log group."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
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
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}:*"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="own-log-group",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": log_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-log-group"),
            "NoSuchEntity",
        )
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("index.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A new role is not assumable by Lambda at once; it answers InvalidParameterValueException.
    for attempt in range(8):
        try:
            fn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role["Arn"],
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Tags=_MARK,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 8))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    arn = fn["FunctionArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:function:{name}", arn), (
        f"FunctionArn must be the function's ARN in this Region, got a value of length {len(arn)}"
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A WebSocket API refuses a Lambda AWS_PROXY integration with PayloadFormatVersion 2.0 with
    400 BadRequestException and stores nothing; the same request with 1.0 is created and read back.
    """
    agw = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-wspfv-")
    fn_arn = _function(ctx, name)

    api = agw.create_api(
        Name=name,
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_MARK,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"ApiId must be 10 lowercase alphanumerics, got a value of length {len(api_id)}"
    )

    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"

    got = _refusal(
        lambda: agw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationUri=uri,
            PayloadFormatVersion="2.0",
        )
    )
    assert got == ("BadRequestException", 400, "Unsupported PayloadFormatVersion: 2.0"), (
        f"a WebSocket AWS_PROXY integration with PayloadFormatVersion 2.0 must be refused 400 "
        f"BadRequestException 'Unsupported PayloadFormatVersion: 2.0', got {got!r}"
    )
    stored = agw.get_integrations(ApiId=api_id).get("Items", [])
    assert stored == [], f"the refused request still stored {len(stored)} integration(s): {stored!r}"

    # Positive control: the identical request with 1.0.
    made = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=uri,
        PayloadFormatVersion="1.0",
    )
    integration_id = made["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration_id), (
        f"IntegrationId must be 7 lowercase alphanumerics, got a value of length {len(integration_id)}"
    )
    read = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
    seen = (read.get("IntegrationType"), read.get("IntegrationUri"), read.get("PayloadFormatVersion"))
    assert seen == ("AWS_PROXY", uri, "1.0"), (
        f"GetIntegration must read back AWS_PROXY, the function's invocation URI and 1.0, got "
        f"type={seen[0]!r} uri_matches={seen[1] == uri} version={seen[2]!r}"
    )
    listed = [i["IntegrationId"] for i in agw.get_integrations(ApiId=api_id).get("Items", [])]
    assert listed == [integration_id], (
        f"GetIntegrations must list only the accepted integration, got {len(listed)} item(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

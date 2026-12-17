"""additional-lambda-provider-ttl-above-3600-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "additional-lambda-provider-ttl-above-3600-rejected"
GROUP = "authorization-config-limits"
SERVICES = ["appsync"]

CEILING_S = 3600

HANDLER_SOURCE = "def handler(event, context):\n    return {'isAuthorized': False}\n"

LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

REFUSAL = ("BadRequestException", f"Authorizer result TTL cannot be > {CEILING_S}")


def _teardown(undo, *not_found):
    """Cleanup that runs ``undo``; only the resource's own not-found codes mean already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps coming back."""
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
                raise AssertionError(f"log group {name} still present after {budget_s:.0f}s")
            time.sleep(interval_s)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _package():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", HANDLER_SOURCE)
    return buf.getvalue()


def _create_authorizer(lam, name, role_arn):
    """Create the authorizer function, retrying while Lambda cannot yet assume the new role."""
    for attempt in range(1, 9):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": _package()}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the authorizer function was never created")


def _api_names(appsync):
    names = set()
    for page in appsync.get_paginator("list_graphql_apis").paginate():
        names.update(api["name"] for api in page["graphqlApis"])
    return names


def _lambda_provider(fn_arn, ttl):
    return [{"authenticationType": "AWS_LAMBDA",
             "lambdaAuthorizerConfig": {"authorizerUri": fn_arn,
                                        "authorizerResultTtlInSeconds": ttl}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An additional AWS_LAMBDA provider caches authorizer results for at most 3600 s: 3601 is
    refused and creates no API, while 3600 is stored and read back as configured.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_LambdaAuthorizerConfig.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appsync = ctx.client("appsync")

    role_name = ctx.unique_name("sim2real-ttlgate-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-ttlgate-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _create_authorizer(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    over_name = ctx.unique_name("sim2real-ttl-over-")
    over_id = []

    def _create_over():
        api = appsync.create_graphql_api(
            name=over_name, authenticationType="API_KEY",
            additionalAuthenticationProviders=_lambda_provider(fn_arn, CEILING_S + 1),
            tags={"sim2real": CHECK},
        )["graphqlApi"]
        over_id.append(api["apiId"])
        ctx.on_cleanup(_teardown(lambda aid=api["apiId"]: appsync.delete_graphql_api(apiId=aid),
                                 "NotFoundException"))
        return api

    got = _refusal(_create_over)
    assert got == REFUSAL, f"a {CEILING_S + 1} s authorizer TTL answered {got!r}, not {REFUSAL!r}"
    assert over_id == [], f"the refused request still created API ids {over_id!r}"

    at_name = ctx.unique_name("sim2real-ttl-at-")
    api = appsync.create_graphql_api(
        name=at_name, authenticationType="API_KEY",
        additionalAuthenticationProviders=_lambda_provider(fn_arn, CEILING_S),
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    listed = _api_names(appsync)
    assert at_name in listed, "ListGraphqlApis does not show the API whose create was accepted"
    assert over_name not in listed, "ListGraphqlApis shows the API whose create was refused"

    stored = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    providers = stored.get("additionalAuthenticationProviders")
    assert isinstance(providers, list) and len(providers) == 1, (
        f"GetGraphqlApi lists additional providers {providers!r}")
    assert providers[0]["authenticationType"] == "AWS_LAMBDA", (
        f"the stored provider is {providers[0].get('authenticationType')!r}")
    config = providers[0].get("lambdaAuthorizerConfig") or {}
    assert config.get("authorizerResultTtlInSeconds") == CEILING_S, (
        f"the stored authorizer TTL is {config.get('authorizerResultTtlInSeconds')!r}")
    assert config.get("authorizerUri") == fn_arn, "the stored authorizer names another function"
    assert stored["authenticationType"] == "API_KEY", (
        f"the primary mode became {stored.get('authenticationType')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

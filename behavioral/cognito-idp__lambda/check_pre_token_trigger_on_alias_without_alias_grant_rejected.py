"""pre-token-trigger-on-alias-without-alias-grant-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-token-trigger-on-alias-without-alias-grant-rejected"
GROUP = "lambda-triggers"
SERVICES = ["cognito-idp", "lambda"]

_HANDLER = """
import os


def handler(event, context):
    event["response"]["claimsOverrideDetails"] = {
        "claimsToAddOrOverride": {"release_tag": os.environ["RELEASE_TAG"]}
    }
    return event
"""

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _zip_handler() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying only while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip_handler()}, Timeout=3, MemorySize=128,
                Environment={"Variables": {"RELEASE_TAG": "first-release"}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _set_tag_and_wait(lam, name: str, tag: str) -> None:
    lam.update_function_configuration(
        FunctionName=name, Environment={"Variables": {"RELEASE_TAG": tag}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _claims(id_token: str) -> dict:
    payload = id_token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the sign-in to be refused, but it returned {sorted(result)!r}")


def _sign_in_tag(ctx, idp, pool_id, client_id, username, password, want: str) -> str:
    """Sign in until the ID token's release_tag reads ``want`` or the bound runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    tag = None
    for attempt in range(10):
        try:
            tokens = _sign_in(idp, pool_id, client_id, username, password)
            tag = _claims(tokens["IdToken"]).get("release_tag")
        except ClientError as exc:
            # A new invoke grant on the alias may take a moment to reach Cognito.
            if exc.response["Error"]["Code"] != "UnexpectedLambdaException":
                raise
            tag = None
        if tag == want or time.monotonic() > deadline or attempt == 9:
            return tag
        time.sleep(min(2 ** attempt, 8))
    return tag


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A trigger set to an alias ARN is refused when only the unqualified function grants Cognito
    invoke; with a grant on the alias, tokens carry the aliased version's claim, not $LATEST's.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html
    """
    idp, lam, iam, logs = (ctx.client("cognito-idp"), ctx.client("lambda"), ctx.client("iam"),
                           ctx.client("logs"))

    role_name = ctx.unique_name("sim2real-xsvc-trig-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-trig-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    first = lam.publish_version(FunctionName=fn_name)["Version"]
    _set_tag_and_wait(lam, fn_name, "second-release")
    second = lam.publish_version(FunctionName=fn_name)["Version"]
    _set_tag_and_wait(lam, fn_name, "unpublished-latest")
    assert (first, second) == ("1", "2"), (
        f"the first two published versions of a new function are {first!r} and {second!r}")

    alias_arn = lam.create_alias(FunctionName=fn_name, Name="live",
                                 FunctionVersion=first)["AliasArn"]
    assert alias_arn.endswith(f":function:{fn_name}:live"), (
        f"CreateAlias returned an AliasArn of length {len(alias_arn)} not ending in the alias")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-alias-trig-"),
        LambdaConfig={"PreTokenGeneration": alias_arn}, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    configured = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert configured.get("PreTokenGeneration") == alias_arn, (
        f"DescribeUserPool reports PreTokenGeneration of length "
        f"{len(configured.get('PreTokenGeneration') or '')}, not the alias ARN it was given")

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="alias-trigger-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = "alias-" + uuid.uuid4().hex[:10]
    password = "Tk-" + uuid.uuid4().hex + "Zz9!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    # The grant names the function without a qualifier, so it covers $LATEST only.
    lam.add_permission(FunctionName=fn_name, StatementId="cognito-unqualified",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool_arn)
    unqualified = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])["Statement"]
    assert [s["Sid"] for s in unqualified] == ["cognito-unqualified"], (
        f"the unqualified function policy holds statements {[s['Sid'] for s in unqualified]!r}")

    refused = _refusal(lambda: _sign_in(idp, pool_id, client_id, username, password))
    assert refused == ("UnexpectedLambdaException",
                       "PreTokenGeneration invocation failed due to error AccessDeniedException."), (
        f"signing in through an alias trigger Cognito may not invoke returned {refused!r}")
    alias_policy = _refusal(lambda: lam.get_policy(FunctionName=fn_name, Qualifier="live"))
    assert alias_policy == ("ResourceNotFoundException",
                            "The resource you requested does not exist."), (
        f"GetPolicy on the alias that holds no grant returned {alias_policy!r}")

    lam.add_permission(FunctionName=fn_name, Qualifier="live", StatementId="cognito-alias",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool_arn)
    pinned = _sign_in_tag(ctx, idp, pool_id, client_id, username, password, "first-release")
    assert pinned == "first-release", (
        f"with the alias on version {first}, the ID token's release_tag is {pinned!r}; $LATEST "
        f"would give 'unpublished-latest'")

    lam.update_alias(FunctionName=fn_name, Name="live", FunctionVersion=second)
    moved = _sign_in_tag(ctx, idp, pool_id, client_id, username, password, "second-release")
    assert moved == "second-release", (
        f"after the alias moved to version {second}, the ID token's release_tag is {moved!r}")
    still = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert still.get("PreTokenGeneration") == alias_arn, (
        "moving the alias changed the pool's configured PreTokenGeneration ARN")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

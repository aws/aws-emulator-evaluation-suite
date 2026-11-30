"""pre-authentication-sees-user-not-found-for-an-unknown-user-under-existence-error-prevention."""
from __future__ import annotations

import json
import time
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pre-authentication-sees-user-not-found-for-an-unknown-user-under-existence-error-prevention"
GROUP = "triggers"
SERVICES = ["cognito-idp", "lambda", "sqs"]

PASSWORD = "Sup3r-Secret-Passw0rd!"

_UNKNOWN_USER_REFUSED = ("NotAuthorizedException", "Incorrect username or password.")

_FORWARDER_SOURCE = """
import json
import os

import boto3

_sqs = boto3.client("sqs")


def lambda_handler(event, context):
    _sqs.send_message(
        QueueUrl=os.environ["FORWARD_QUEUE_URL"],
        MessageBody=json.dumps({
            "triggerSource": event["triggerSource"],
            "userName": event["userName"],
            "userNotFound": event.get("request", {}).get("userNotFound"),
        }),
    )
    return event
"""


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With PreventUserExistenceErrors ENABLED, a sign-in for a username the pool does not hold
    still invokes the PreAuthentication trigger with request.userNotFound true and is refused with
    NotAuthorizedException, while the known user's event carries userNotFound false."""
    cog = ctx.client("cognito-idp")
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-preauth-queue-"),
                                 tags={"sim2real:managed": "true"})["QueueUrl"]
    ctx.on_cleanup(lambda _q=queue_url: sqs.delete_queue(QueueUrl=_q))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    forwarder_arn, forwarder_name = _deploy_forwarder(ctx, lam, iam, logs, queue_url, queue_arn)

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-preauth-pool-"),
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-xsvc"},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(lambda _p=pool_id: cog.delete_user_pool(UserPoolId=_p))
    lam.add_permission(FunctionName=forwarder_name, StatementId="allow-cognito-invoke",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool_arn)
    cog.update_user_pool(UserPoolId=pool_id, LambdaConfig={"PreAuthentication": forwarder_arn})
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-preauth-client-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        PreventUserExistenceErrors="ENABLED",
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c))

    known_user = ctx.unique_name("sim2real-xsvc-preauth-known-")
    cog.admin_create_user(UserPoolId=pool_id, Username=known_user, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda _p=pool_id, _u=known_user: cog.admin_delete_user(UserPoolId=_p, Username=_u))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=known_user, Password=PASSWORD, Permanent=True)
    unknown_user = ctx.unique_name("sim2real-xsvc-preauth-unknown-")

    def sign_in(username):
        return cog.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters={"USERNAME": username, "PASSWORD": PASSWORD})

    known_tokens = _retry_while_propagating(lambda: sign_in(known_user))
    assert known_tokens.get("AuthenticationResult", {}).get("AccessToken"), (
        f"the known user's sign-in produced no tokens once the trigger was reachable: {known_tokens!r}"
    )

    _expect_error(lambda: sign_in(unknown_user), *_UNKNOWN_USER_REFUSED)

    flags_by_user = _drain_until_both_present(sqs, queue_url, known_user, unknown_user)
    assert flags_by_user[known_user] is False, (
        f"the known user's PreAuthentication event carried userNotFound={flags_by_user[known_user]!r}"
    )
    assert flags_by_user[unknown_user] is True, (
        f"the unknown user's PreAuthentication event carried userNotFound={flags_by_user[unknown_user]!r}"
    )


# ===== helpers =====

def _expect_error(fn, code: str, message: str) -> None:
    """Assert fn() raises exactly (code, message); an unexpected success names what came back."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        assert error["Code"] == code, (
            f"expected code {code!r}, got {error['Code']!r}: {error.get('Message')!r}"
        )
        assert error.get("Message") == message, (
            f"expected message {message!r}, got {error.get('Message')!r}"
        )
        return
    raise AssertionError(f"expected {code} ({message!r}), call returned {result!r} instead")


def _retry_while_propagating(fn, deadline_s: float = 90.0):
    """Retry fn() while Cognito's Lambda resource-policy permission is still propagating.

    A sign-in can surface the trigger's own permission lag as a Lambda invocation error before
    the IAM-side grant from add_permission has taken effect; that is a setup race, not a result."""
    deadline = time.monotonic() + deadline_s
    last_error = None
    for attempt in range(1, 11):
        if time.monotonic() >= deadline:
            break
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("UserLambdaValidationException", "InvalidLambdaResponseException",
                            "InternalErrorException"):
                raise
            last_error = exc
            time.sleep(min(2.0 * attempt, 12.0))
    raise AssertionError(
        f"the trigger never became invocable within {deadline_s}s: {last_error!r}"
    )


def _drain_until_both_present(sqs, queue_url: str, *expected_users: str, deadline_s: float = 45.0):
    """Receive-and-delete PreAuthentication_Authentication events until every expected username
    has been seen, returning {username: userNotFound}."""
    seen: dict[str, bool] = {}
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline and not all(u in seen for u in expected_users):
        page = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for message in page.get("Messages", []):
            body = json.loads(message["Body"])
            if body["triggerSource"] == "PreAuthentication_Authentication":
                seen[body["userName"]] = body["userNotFound"]
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
    missing = [u for u in expected_users if u not in seen]
    assert not missing, f"no PreAuthentication event arrived for {missing!r} within {deadline_s}s; seen {seen!r}"
    return seen


def _deploy_forwarder(ctx, lam, iam, logs, queue_url: str, queue_arn: str) -> tuple[str, str]:
    """Create a Lambda that forwards each invocation event to ``queue_url``, with a role scoped
    to that queue and to writing its own logs. Returns (function ARN, function name)."""
    role_name = ctx.unique_name("sim2real-xsvc-preauth-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Path="/sim2real/",
                           Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]
    ctx.on_cleanup(lambda: _teardown_role(iam, role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="forwarder", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": "arn:aws:logs:*:*:*"},
        ],
    }))

    package = BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("lambda_function.py", _FORWARDER_SOURCE)

    fn_name = ctx.unique_name("sim2real-xsvc-preauth-fn-")
    fn = _create_function_retrying_role_propagation(
        lam, fn_name, role["Arn"], package.getvalue(), {"FORWARD_QUEUE_URL": queue_url})
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return fn["FunctionArn"], fn_name


def _create_function_retrying_role_propagation(lam, fn_name: str, role_arn: str,
                                                zip_bytes: bytes, env: dict[str, str],
                                                deadline_s: float = 60.0) -> dict:
    """create_function, retried while the role IAM just created is not yet assumable."""
    deadline = time.monotonic() + deadline_s
    last_error = None
    while time.monotonic() < deadline:
        try:
            return lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=role_arn,
                Handler="lambda_function.lambda_handler", Code={"ZipFile": zip_bytes},
                Timeout=30, MemorySize=128, Environment={"Variables": env},
                Tags={"sim2real:managed": "true"},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last_error = exc
            time.sleep(3.0)
    raise AssertionError(f"role {role_arn} never became assumable within {deadline_s}s: {last_error!r}")


def _teardown_role(iam, role_name: str) -> None:
    """Detach and delete every policy on a role before deleting it; tolerate it being already gone."""
    try:
        for policy_name in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Lambda creates the group asynchronously after invocation and can recreate it once more
    while buffered log events are still flushing, so one delete is not enough to call it gone."""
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
                    f"{name} still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

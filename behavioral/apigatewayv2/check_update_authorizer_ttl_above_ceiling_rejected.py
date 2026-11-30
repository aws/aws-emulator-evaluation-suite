"""update-authorizer-ttl-above-ceiling-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-authorizer-ttl-above-ceiling-rejected"
GROUP = "authorizers"
SERVICES = ["apigatewayv2"]

_MARK = {"sim2real": "update-authorizer-ttl-above-ceiling-rejected"}

_HANDLER = "def handler(event, context):\n    return {'isAuthorized': False}\n"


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


def _error(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _function_arn(ctx) -> str:
    """An Active Lambda function, its execution role, and their cleanups; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name("sim2real-behav-authz-ttl-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "lambda.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _MARK.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("authz.py", _HANDLER)
    name = ctx.unique_name("sim2real-behav-authz-ttl-fn-")
    # A new role is not assumable by Lambda until IAM propagates it; nothing reports that.
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="authz.handler",
                Code={"ZipFile": archive.getvalue()}, Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAuthorizer refuses a result TTL of 3601 s, one past the 3600 s ceiling, with
    BadRequestException and leaves the stored TTL as it was; 3600 and 0, the range's two ends,
    are both accepted and read back."""
    agw = ctx.client("apigatewayv2")
    fn_arn = _function_arn(ctx)

    api_id = agw.create_api(
        Name=ctx.unique_name("sim2real-behav-authz-ttl-api-"), ProtocolType="HTTP", Tags=_MARK
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    authz_id = agw.create_authorizer(
        ApiId=api_id,
        Name="ttl-probe",
        AuthorizerType="REQUEST",
        AuthorizerUri=uri,
        AuthorizerPayloadFormatVersion="2.0",
        IdentitySource=["$request.header.X-Probe-Token"],
        AuthorizerResultTtlInSeconds=120,
    )["AuthorizerId"]
    ctx.on_cleanup(_teardown(
        lambda: agw.delete_authorizer(ApiId=api_id, AuthorizerId=authz_id), "NotFoundException"
    ))

    def stored_ttl():
        return agw.get_authorizer(ApiId=api_id, AuthorizerId=authz_id).get(
            "AuthorizerResultTtlInSeconds"
        )

    agw.update_authorizer(ApiId=api_id, AuthorizerId=authz_id, AuthorizerResultTtlInSeconds=3600)
    ceiling = stored_ttl()
    assert ceiling == 3600, f"after updating to the 3600 s ceiling the TTL reads {ceiling!r}"

    code, message = _error(lambda: agw.update_authorizer(
        ApiId=api_id, AuthorizerId=authz_id, AuthorizerResultTtlInSeconds=3601
    ))
    assert code == "BadRequestException", f"a 3601 s TTL update was refused with {code!r}: {message!r}"
    assert message == (
        "Authorizer result TTL outside allowable range. TTL must be between 0 and 3600 seconds."
    ), f"a 3601 s TTL update was refused with message {message!r}"
    kept = stored_ttl()
    assert kept == 3600, f"the refused 3601 s update left the TTL reading {kept!r}"

    agw.update_authorizer(ApiId=api_id, AuthorizerId=authz_id, AuthorizerResultTtlInSeconds=0)
    floor = stored_ttl()
    assert floor == 0, f"after updating to the 0 s floor the TTL reads {floor!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

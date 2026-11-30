"""access-logging-without-log-delivery-permissions-is-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-logging-without-log-delivery-permissions-is-rejected"
GROUP = "access-logging"
SERVICES = ["apigatewayv2", "iam", "logs", "sts"]

_LABEL = {"sim2real": "access-log-delivery-permissions"}
_FORMAT = json.dumps({"rid": "$context.requestId", "code": "$context.status"})

# The CloudWatch Logs actions the caller of UpdateStage needs to turn on HTTP API access logging.
_DELIVERY_ACTIONS = [
    "logs:CreateLogDelivery", "logs:PutResourcePolicy", "logs:UpdateLogDelivery",
    "logs:DeleteLogDelivery", "logs:CreateLogGroup", "logs:DescribeResourcePolicies",
    "logs:GetLogDelivery", "logs:ListLogDeliveries",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected UpdateStage to be refused, but it returned {result!r}")


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _caller_role(ctx, iam, api_id: str, extra_actions: list[str]) -> str:
    """A role this account may assume, allowed the API's own stage calls plus ``extra_actions``."""
    name = ctx.unique_name("sim2real-xsvc-logcaller-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    statements = [{"Effect": "Allow", "Action": ["apigateway:GET", "apigateway:PATCH"],
                   "Resource": f"arn:aws:apigateway:{ctx.region}::/apis/{api_id}/*"},
                  {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}]
    if extra_actions:
        statements.append({"Effect": "Allow", "Action": extra_actions, "Resource": "*"})
    iam.put_role_policy(RoleName=name, PolicyName="stage-caller", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _as_role(ctx, role_arn: str, api_id: str):
    """(apigatewayv2 client signing as ``role_arn``, session ARN) once the role can read the stage."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            session = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-stage-caller")
            creds = session["Credentials"]
            client = ctx.client("apigatewayv2", creds={
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"]})
            client.get_stage(ApiId=api_id, StageName="$default")
            return client, session["AssumedRoleUser"]["Arn"]
        except ClientError as exc:
            # A new role and its policy become usable only after IAM propagation.
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller allowed the stage update but not CloudWatch Logs log delivery cannot turn on
    access logging and nothing is stored; a caller also granted the delivery actions can.
    """
    agw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    group = f"/sim2real/xsvc/{ctx.unique_name('apigw-perm-')}"
    logs.create_log_group(logGroupName=group, tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    settings = {"DestinationArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                "Format": _FORMAT}

    api_id = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-perm-"), ProtocolType="HTTP",
                            Tags=_LABEL)["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    agw.create_stage(ApiId=api_id, StageName="$default", Tags=_LABEL)

    bare, bare_session = _as_role(ctx, _caller_role(ctx, iam, api_id, []), api_id)
    granted, _ = _as_role(ctx, _caller_role(ctx, iam, api_id, _DELIVERY_ACTIONS), api_id)

    code, message = _refusal(lambda: bare.update_stage(
        ApiId=api_id, StageName="$default", AccessLogSettings=settings))
    # The message names the caller's own session, compared here as a placeholder.
    shown = message.replace(bare_session, "<caller>")
    want = ("Insufficient permissions to enable logging. User: <caller> is not authorized to"
            " perform: logs:CreateLogDelivery because no identity-based policy allows the"
            " logs:CreateLogDelivery action")
    assert (code, shown) == ("BadRequestException", want), (
        f"enabling access logs without the log delivery actions gave {(code, message)!r}"
    )
    stored = agw.get_stage(ApiId=api_id, StageName="$default").get("AccessLogSettings")
    assert not stored, f"the refused settings were still stored on the stage: {stored!r}"

    # The same caller may still change what needs no log delivery.
    described = bare.update_stage(ApiId=api_id, StageName="$default",
                                  Description="sim2real stage")
    assert described["Description"] == "sim2real stage", f"UpdateStage returned {described!r}"

    updated = granted.update_stage(ApiId=api_id, StageName="$default", AccessLogSettings=settings)
    assert updated["AccessLogSettings"] == settings, (
        f"the granted caller's UpdateStage echoed {updated.get('AccessLogSettings')!r}"
    )
    read = agw.get_stage(ApiId=api_id, StageName="$default")["AccessLogSettings"]
    assert read == settings, f"GetStage holds {read!r}, not the granted caller's settings"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

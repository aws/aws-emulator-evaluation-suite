"""refarch-sftp-logging-role-and-structured-destinations-are-mutually-exclusive."""

from __future__ import annotations

import datetime
import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-logging-role-and-structured-destinations-are-mutually-exclusive"
GROUP = "environment-fidelity"
SERVICES = ['transfer']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A server with only loggingRole omits structuredLogDestinations, and vice versa.

    The absent field tells a caller whether logs go to the service-managed group or a declared one.
    """
    role = _make_logging_role(ctx)
    legacy = _server(ctx, _make_server(ctx, LoggingRole=role))
    assert legacy.get("LoggingRole") == role, (
        f"the server reports LoggingRole {legacy.get('LoggingRole')!r}, not the declared {role!r}"
    )
    assert "StructuredLogDestinations" not in legacy, (
        f"a server declaring only LoggingRole reports "
        f"StructuredLogDestinations={legacy['StructuredLogDestinations']!r}; real AWS omits the key "
        f"entirely, and that omission is what says the server logs to the service-managed group "
        f"/aws/transfer/<server-id> rather than to a declared one"
    )
    assert legacy["IdentityProviderType"] == "SERVICE_MANAGED", (
        f"IdentityProviderType came back {legacy['IdentityProviderType']!r}, not the declared "
        f"SERVICE_MANAGED"
    )
    assert legacy["Protocols"] == ["SFTP"], (
        f"Protocols came back {legacy['Protocols']!r}, not the declared ['SFTP']"
    )

    # The control: declaring the newer destination field must omit LoggingRole.
    # The destination must be a real log group's exact ARN; a wildcard ARN fails CreateServer
    # ('Unable to enable logging') because Transfer resolves it at create time.
    logs = ctx.client("logs")
    group = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(lambda: _drop_log_group(ctx, group))
    group_arn = [g["arn"] for g in logs.describe_log_groups(
        logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group][0]
    modern = _server(ctx, _make_server(ctx, StructuredLogDestinations=[group_arn]))
    assert modern.get("StructuredLogDestinations") == [group_arn], (
        f"the server reports StructuredLogDestinations "
        f"{modern.get('StructuredLogDestinations')!r}, not the declared [{group_arn!r}]"
    )
    assert "LoggingRole" not in modern, (
        f"a server declaring only StructuredLogDestinations reports "
        f"LoggingRole={modern['LoggingRole']!r}; the legacy field must be absent, which is what "
        f"makes the pair a usable diagnostic"
    )

def _drop_log_group(ctx, name: str) -> None:
    try:
        ctx.client("logs").delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"log group {name}: {exc}") from exc


def _make_logging_role(ctx) -> str:
    """The role-based `loggingRole` the reference stack attaches to the server."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-refarch-sftp-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "transfer.amazonaws.com"},
                           "Action": "sts:AssumeRole"}]}),
        Description="IAM role for Transfer Family CloudWatch logging",
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=name, PolicyName="transfer-logging",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents", "logs:DescribeLogStreams"],
                           "Resource": f"arn:aws:logs:{ctx.region}:*:log-group:/aws/transfer/*"}]}),
    )
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    return arn

def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for policy in iam.list_role_policies(RoleName=name).get("PolicyNames") or []:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"role {name}: {exc}") from exc

def _make_server(ctx, **kwargs) -> str:
    """A SERVICE_MANAGED SFTP server on a PUBLIC endpoint, tagged at creation."""
    tr = ctx.client("transfer")
    name = ctx.unique_name("sim2real-refarch-sftp-")
    params = {"EndpointType": "PUBLIC", "Protocols": ["SFTP"],
              "IdentityProviderType": "SERVICE_MANAGED",
              "Tags": [{"Key": "Name", "Value": name},
                       {"Key": "sim2real", "Value": "refarch-sftp"}]}
    params.update(kwargs)
    server_id = tr.create_server(**params)["ServerId"]
    ctx.on_cleanup(lambda: _drop_server(ctx, server_id))
    return server_id

def _drop_server(ctx, server_id: str) -> None:
    try:
        ctx.client("transfer").delete_server(ServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"transfer server {server_id}: {exc}") from exc

def _server(ctx, server_id: str) -> dict:
    return ctx.client("transfer").describe_server(ServerId=server_id)["Server"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""refarch-sftp-create-user-rejects-overlapping-home-directory-mappings."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-create-user-rejects-overlapping-home-directory-mappings"
GROUP = "alarm-validation"
SERVICES = ["transfer"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUser refuses LOGICAL mappings that overlap ("/" plus "/inbound") with an error naming the
    overlapped entry and creates no user; the same request with two disjoint entries is accepted.
    """
    tr = ctx.client("transfer")
    role = _make_logging_role(ctx)
    server_id = _make_server(ctx, LoggingRole=role)

    got = _error(lambda: tr.create_user(
        ServerId=server_id, UserName="sftp-user", Role=role, HomeDirectoryType="LOGICAL",
        HomeDirectoryMappings=[
            {"Entry": "/", "Target": "/sim2real-refarch-sftp-data/sftp-user"},
            {"Entry": "/inbound", "Target": "/sim2real-refarch-sftp-data/inbound"}]))
    expected = ("InvalidRequestException", "[Contains overlapping mapping with: /inbound]")
    assert got == expected, f"overlapping home-directory mappings returned {got!r}, expected {expected!r}"
    users = [u["UserName"] for page in tr.get_paginator("list_users").paginate(ServerId=server_id)
             for u in page["Users"]]
    assert users == [], f"the refused request still created {users!r}"

    # The control: two NON-overlapping siblings, everything else identical.
    tr.create_user(
        ServerId=server_id, UserName="sftp-user", Role=role, HomeDirectoryType="LOGICAL",
        HomeDirectoryMappings=[
            {"Entry": "/inbound", "Target": "/sim2real-refarch-sftp-data/inbound"},
            {"Entry": "/outbound", "Target": "/sim2real-refarch-sftp-data/outbound"}])
    ctx.on_cleanup(lambda: _drop_user(ctx, server_id, "sftp-user"))
    got_user = tr.describe_user(ServerId=server_id, UserName="sftp-user")["User"]
    assert [m["Entry"] for m in got_user["HomeDirectoryMappings"]] == ["/inbound", "/outbound"], (
        f"the control's mappings came back {got_user['HomeDirectoryMappings']!r}; two disjoint entries "
        f"are legal, so the refusal above is the overlap and not the count"
    )


def _make_logging_role(ctx) -> str:
    """A role the Transfer service may assume, used as the server's logging role and users' role."""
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
        Tags=[{"Key": "sim2real", "Value": "refarch-sftp"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.put_role_policy(
        RoleName=name, PolicyName="transfer-logging",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents", "logs:DescribeLogStreams"],
                           "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/transfer/*"}]}),
    )
    return arn


def _drop_role(ctx, name: str) -> None:
    """Delete the role and its inline policies; a role already gone is fine, anything else raises."""
    iam = ctx.client("iam")
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _make_server(ctx, **kwargs) -> str:
    """A tagged SERVICE_MANAGED SFTP server on a PUBLIC endpoint, deleted on cleanup."""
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
    """Delete the server; a server already gone is fine, any other failure raises."""
    try:
        ctx.client("transfer").delete_server(ServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_user(ctx, server_id: str, user_name: str) -> None:
    """Delete the user; a user already gone is fine, any other failure raises."""
    try:
        ctx.client("transfer").delete_user(ServerId=server_id, UserName=user_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

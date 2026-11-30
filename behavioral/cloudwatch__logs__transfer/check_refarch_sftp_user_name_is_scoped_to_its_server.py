"""refarch-sftp-user-name-is-scoped-to-its-server."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-user-name-is-scoped-to-its-server"
GROUP = "alarm-validation"
SERVICES = ["transfer"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user exists only on the server it was created on: DescribeUser for it on a sibling server is
    'Unknown user', and the same UserName can then be created there as an independent user.
    """
    tr = ctx.client("transfer")
    role = _make_logging_role(ctx)
    first = _make_server(ctx, LoggingRole=role)
    second = _make_server(ctx, LoggingRole=role)
    tr.create_user(ServerId=first, UserName="sftp-user", Role=role, HomeDirectoryType="PATH",
                   HomeDirectory="/sim2real-refarch-sftp-data/first")
    ctx.on_cleanup(lambda: _drop_user(ctx, first, "sftp-user"))
    control = tr.describe_user(ServerId=first, UserName="sftp-user")
    assert (control["ServerId"], control["User"]["UserName"]) == (first, "sftp-user"), (
        f"control: DescribeUser on the owning server returned {control['ServerId']!r}/{control['User']['UserName']!r}"
    )

    got = _error(lambda: tr.describe_user(ServerId=second, UserName="sftp-user"))
    assert got == ("ResourceNotFoundException", "Unknown user"), (
        f"DescribeUser on the sibling server returned {got!r}, expected ('ResourceNotFoundException', 'Unknown user')"
    )
    listed = [u["UserName"] for page in tr.get_paginator("list_users").paginate(ServerId=second)
              for u in page["Users"]]
    assert listed == [], f"the sibling server lists users {listed!r}"

    tr.create_user(ServerId=second, UserName="sftp-user", Role=role, HomeDirectoryType="PATH",
                   HomeDirectory="/sim2real-refarch-sftp-data/second")
    ctx.on_cleanup(lambda: _drop_user(ctx, second, "sftp-user"))
    homes = {sid: tr.describe_user(ServerId=sid, UserName="sftp-user")["User"]["HomeDirectory"]
             for sid in (first, second)}
    assert homes == {first: "/sim2real-refarch-sftp-data/first", second: "/sim2real-refarch-sftp-data/second"}, (
        f"the two same-named users report home directories {homes!r}; each must keep its own"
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

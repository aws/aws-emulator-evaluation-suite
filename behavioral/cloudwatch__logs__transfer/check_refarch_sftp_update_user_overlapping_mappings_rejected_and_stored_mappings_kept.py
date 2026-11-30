"""refarch-sftp-update-user-overlapping-mappings-rejected-and-stored-mappings-kept."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-update-user-overlapping-mappings-rejected-and-stored-mappings-kept"
GROUP = "environment-fidelity"
SERVICES = ["transfer"]

_DISJOINT = [{"Entry": "/inbound", "Target": "/sim2real-refarch-sftp-data/inbound"},
             {"Entry": "/outbound", "Target": "/sim2real-refarch-sftp-data/outbound"}]
_OVERLAPPING = [{"Entry": "/", "Target": "/sim2real-refarch-sftp-data/sftp-user"},
                {"Entry": "/inbound", "Target": "/sim2real-refarch-sftp-data/inbound"}]
_REPLACEMENT = [{"Entry": "/archive", "Target": "/sim2real-refarch-sftp-data/archive"}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateUser refuses overlapping LOGICAL mappings and leaves the stored mappings untouched; a
    disjoint update then replaces the whole list rather than merging into it.
    """
    tr = ctx.client("transfer")
    role = _make_logging_role(ctx)
    server_id = _make_server(ctx, LoggingRole=role)
    tr.create_user(ServerId=server_id, UserName="sftp-user", Role=role, HomeDirectoryType="LOGICAL",
                   HomeDirectoryMappings=_DISJOINT)
    ctx.on_cleanup(lambda: _drop_user(ctx, server_id, "sftp-user"))
    assert _mappings(tr, server_id) == _DISJOINT, f"control: created mappings read back {_mappings(tr, server_id)!r}"

    got = _error(lambda: tr.update_user(ServerId=server_id, UserName="sftp-user",
                                        HomeDirectoryType="LOGICAL", HomeDirectoryMappings=_OVERLAPPING))
    expected = ("InvalidRequestException", "[Contains overlapping mapping with: /inbound]")
    assert got == expected, f"UpdateUser with overlapping mappings returned {got!r}, expected {expected!r}"
    assert _mappings(tr, server_id) == _DISJOINT, (
        f"the refused UpdateUser changed the stored mappings to {_mappings(tr, server_id)!r}"
    )

    tr.update_user(ServerId=server_id, UserName="sftp-user", HomeDirectoryType="LOGICAL",
                   HomeDirectoryMappings=_REPLACEMENT)
    assert _mappings(tr, server_id) == _REPLACEMENT, (
        f"a disjoint UpdateUser must replace the whole list with {_REPLACEMENT!r}, got {_mappings(tr, server_id)!r}"
    )


def _mappings(tr, server_id):
    return tr.describe_user(ServerId=server_id, UserName="sftp-user")["User"]["HomeDirectoryMappings"]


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

"""refarch-sftp-deleted-user-name-is-reusable-without-carrying-old-state."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-deleted-user-name-is-reusable-without-carrying-old-state"
GROUP = "alarm-validation"
SERVICES = ["transfer"]

# A real 2048-bit RSA public key that Transfer accepts. A public key is not a secret.
_KEY_PAYLOAD = (
    'AAAAB3NzaC1yc2EAAAADAQABAAABAQDsCjIO8pcN8dl7lEHZ/LZdetfyp08qzcCli+NzEpgiyFtrspSd2yApFbR8'
    'rrnO7Oq1TKPSwXF/icHA8XVp/MR+MndNykPPOQ6gEUxawqB0ASe7NupvL4F0cuuaePXwjf4rLJzOAmJOOx6GTvGT'
    'GDFzWjajkAXLYQK/QKE6eRAcbfWYlwX6jyNRI9IWu7pPVecmg3DjI9SwPDq5fpr8/S2PGVRXSgF4VUN3asiyB9ml'
    'OviQvW5mGlOFnADjLGA4rmf0rx2ZXpbDskZsKFpp8537sVRMSIrWE7pQUFUsi4zPLM7G+/2Sy/u6j8O4Es/6kVDA'
    'hP33H6TEMTSAMK4It27h'
)
_KEY_BODY = f"ssh-rsa {_KEY_PAYLOAD}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After DeleteUser the same UserName can be created again on the same server, and the new user
    carries only what its own CreateUser declared: a redeploy must not inherit the old home, tags or keys.
    """
    tr = ctx.client("transfer")
    role = _make_logging_role(ctx)
    server_id = _make_server(ctx, LoggingRole=role)
    tr.create_user(ServerId=server_id, UserName="sftp-user", Role=role, HomeDirectoryType="PATH",
                   HomeDirectory="/sim2real-refarch-sftp-data/first",
                   Tags=[{"Key": "generation", "Value": "first"}])
    ctx.on_cleanup(lambda: _drop_user(ctx, server_id, "sftp-user"))
    tr.import_ssh_public_key(ServerId=server_id, UserName="sftp-user", SshPublicKeyBody=_KEY_BODY)
    old = tr.describe_user(ServerId=server_id, UserName="sftp-user")["User"]
    assert old["HomeDirectory"] == "/sim2real-refarch-sftp-data/first", f"control user: {old!r}"
    assert old["Tags"] == [{"Key": "generation", "Value": "first"}], f"control user tags: {old['Tags']!r}"
    assert len(old["SshPublicKeys"]) == 1, f"control user should carry the one imported key: {old['SshPublicKeys']!r}"

    tr.delete_user(ServerId=server_id, UserName="sftp-user")
    got = _error(lambda: tr.describe_user(ServerId=server_id, UserName="sftp-user"))
    assert got == ("ResourceNotFoundException", "Unknown user"), (
        f"DescribeUser after DeleteUser returned {got!r}, expected ('ResourceNotFoundException', 'Unknown user')"
    )

    tr.create_user(ServerId=server_id, UserName="sftp-user", Role=role, HomeDirectoryType="PATH",
                   HomeDirectory="/sim2real-refarch-sftp-data/second")
    new = tr.describe_user(ServerId=server_id, UserName="sftp-user")["User"]
    assert new["HomeDirectory"] == "/sim2real-refarch-sftp-data/second", (
        f"the re-created user's HomeDirectory is {new.get('HomeDirectory')!r}, not the one it declared"
    )
    assert new["Tags"] == [], f"the re-created user inherited tags {new['Tags']!r} from the deleted one"
    assert new["SshPublicKeys"] == [], f"the re-created user carries keys {new['SshPublicKeys']!r}"
    users = [u["UserName"] for page in tr.get_paginator("list_users").paginate(ServerId=server_id)
             for u in page["Users"]]
    assert users == ["sftp-user"], f"after re-creating the name the server lists {users!r}"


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

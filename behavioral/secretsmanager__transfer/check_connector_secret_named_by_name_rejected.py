"""connector-secret-named-by-name-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connector-secret-named-by-name-rejected"
GROUP = "validation"
SERVICES = ["secretsmanager", "transfer"]

_ARN_PATTERN = "arn:[\\w-]+:secretsmanager:[\\w-]+:[0-9]{12}:secret:[0-9a-zA-Z-\\/_+=.@!]+"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _connectors_at(transfer, url: str) -> list[str]:
    pages = transfer.get_paginator("list_connectors").paginate()
    return [c["ConnectorId"] for page in pages for c in page["Connectors"] if c.get("Url") == url]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SFTP connector names its Secrets Manager login by ARN: the secret's name, which Secrets
    Manager itself resolves, is refused with no connector made, while the ARN is accepted.
    """
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    transfer = ctx.client("transfer")
    base = ctx.unique_name("sim2real-xsvc-conn-")
    url = f"sftp://{base}.example.com"

    secret = sm.create_secret(
        Name=f"{base}-login",
        SecretString=json.dumps({"Username": "sftp-user", "Password": "placeholder-value-0"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    secret_arn, secret_name = secret["ARN"], secret["Name"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_secret(SecretId=secret_arn,
                                                      ForceDeleteWithoutRecovery=True),
                             "ResourceNotFoundException"))
    resolved = sm.describe_secret(SecretId=secret_name)["ARN"]
    assert resolved == secret_arn, "Secrets Manager did not resolve the secret's own name to its ARN"

    role_arn = iam.create_role(
        RoleName=base,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "transfer.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))

    def create(sftp_config: dict) -> dict:
        made = transfer.create_connector(AccessRole=role_arn, Url=url, SftpConfig=sftp_config,
                                         Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(
            lambda cid=made["ConnectorId"]: transfer.delete_connector(ConnectorId=cid),
            "ResourceNotFoundException"))
        return made

    by_name = _refusal(lambda: create({"UserSecretId": secret_name}))
    assert by_name == (
        "ValidationException",
        "1 validation error detected: Value at 'sftpConfig.userSecretId' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}",
    ), f"naming the secret by its name was answered {by_name!r}"

    omitted = _refusal(lambda: create({}))
    assert omitted == ("InvalidRequestException", "UserSecretId is required in SftpConfig"), (
        f"an SFTP connector with no secret was answered {omitted!r}")

    assert _connectors_at(transfer, url) == [], (
        f"a refused create left connectors behind: {_connectors_at(transfer, url)!r}")

    connector_id = create({"UserSecretId": secret_arn})["ConnectorId"]
    described = transfer.describe_connector(ConnectorId=connector_id)["Connector"]
    assert described["SftpConfig"]["UserSecretId"] == secret_arn, (
        "the connector does not name the secret ARN it was created with")
    assert _connectors_at(transfer, url) == [connector_id], (
        f"the connectors at this URL are {_connectors_at(transfer, url)!r}, expected only the new one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

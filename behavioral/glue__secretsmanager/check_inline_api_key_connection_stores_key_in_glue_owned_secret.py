"""inline-api-key-connection-stores-key-in-glue-owned-secret."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-api-key-connection-stores-key-in-glue-owned-secret"
GROUP = "connection-credentials"
SERVICES = ["glue", "secretsmanager"]

# A host that never resolves, so no credential can leave AWS even if validation were attempted.
_SOURCE_URL = "https://api.example.invalid/v1"


def _drop_connection_then_secret(glue, sm, name: str, held: dict) -> None:
    """Delete the connection, then purge the secret Glue made for it, raising on any other error."""
    try:
        glue.delete_connection(ConnectionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise
    arn = held.get("secret")
    if arn:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An ANTHROPIC connection given its credential inline keeps it in a Secrets Manager secret
    that Glue owns, under the key apiKey, and the connection itself returns only the secret ARN.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/anthropic-configuring-connections.html
    """
    glue = ctx.client("glue")
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-xsvc-anthropic-")
    api_key = f"sk-test-{uuid.uuid4().hex}"
    held: dict = {}

    ctx.on_cleanup(lambda: _drop_connection_then_secret(glue, sm, name, held))
    created = glue.create_connection(
        ConnectionInput={
            "Name": name,
            "ConnectionType": "ANTHROPIC",
            "ConnectionProperties": {"URL": _SOURCE_URL},
            "AuthenticationConfiguration": {
                "AuthenticationType": "CUSTOM",
                "CustomAuthenticationCredentials": {"apiKey": api_key},
            },
            "ValidateCredentials": False,
        },
        Tags={"sim2real": CHECK},
    )
    assert created.get("CreateConnectionStatus") == "READY", (
        f"CreateConnectionStatus was {created.get('CreateConnectionStatus')!r}, expected 'READY'"
    )

    conn = glue.get_connection(Name=name, HidePassword=False)["Connection"]
    auth = conn["AuthenticationConfiguration"]
    secret_arn = auth.get("SecretArn")
    assert secret_arn, f"the connection names no SecretArn; its authentication was {auth!r}"
    held["secret"] = secret_arn
    assert auth.get("AuthenticationType") == "CUSTOM", (
        f"AuthenticationType read back as {auth.get('AuthenticationType')!r}, expected 'CUSTOM'"
    )
    assert api_key not in json.dumps(conn, default=str), (
        "GetConnection returned the inline API key itself instead of only the secret reference"
    )

    described = sm.describe_secret(SecretId=secret_arn)
    assert described["ARN"] == secret_arn, (
        "DescribeSecret answered for a different secret than the connection names"
    )
    assert described.get("OwningService") == "glue", (
        f"the secret's OwningService is {described.get('OwningService')!r}, expected 'glue'"
    )
    pattern = rf"glue!{re.escape(ctx.account)}-{re.escape(name)}-\d+"
    assert re.fullmatch(pattern, described["Name"]), (
        f"secret name {described['Name']!r} does not follow glue!<account>-<connection>-<number>"
    )
    owner_tags = {t["Key"]: t["Value"] for t in described.get("Tags", [])}
    assert owner_tags.get("aws:secretsmanager:owningService") == "glue", (
        f"the secret's owning-service tag is {owner_tags.get('aws:secretsmanager:owningService')!r}"
    )

    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert stored == {"apiKey": api_key}, (
        f"the secret holds keys {sorted(stored)!r}; expected exactly ['apiKey'] with the given value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

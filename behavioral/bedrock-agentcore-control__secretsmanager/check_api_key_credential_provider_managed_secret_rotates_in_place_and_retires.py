"""api-key-credential-provider-managed-secret-rotates-in-place-and-retires."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-credential-provider-managed-secret-rotates-in-place-and-retires"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore-control", "secretsmanager"]

_DELETED_MSG = "You can't perform this operation on the secret because it was marked for deletion."


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal; an accepted call raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it answered {answer!r}")


def _values(sm, arn: str, **stage) -> list:
    return list(json.loads(sm.get_secret_value(SecretId=arn, **stage)["SecretString"]).values())


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A MANAGED API key provider stores its key in a service-owned secret; UpdateApiKeyCredentialProvider
    writes the new key as that same secret's AWSCURRENT version, keeping the old one AWSPREVIOUS,
    and deleting the provider marks the secret for deletion.
    """
    control = ctx.client("bedrock-agentcore-control")
    sm = ctx.client("secretsmanager")

    name = ctx.unique_name("sim2real-xsvc-akmanaged-")
    first, second = ctx.unique_name("keyone"), ctx.unique_name("keytwo")

    made = control.create_api_key_credential_provider(name=name, apiKey=first, tags={"sim2real": CHECK})

    def _drop_provider() -> None:
        try:
            control.delete_api_key_credential_provider(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop_provider)

    arn = made["apiKeySecretArn"]["secretArn"]
    assert made["apiKeySecretSource"] == "MANAGED", f"apiKeySecretSource was {made['apiKeySecretSource']!r}"
    assert arn.startswith(f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"), (
        f"the key's secret is not in this account and Region: {arn!r}"
    )
    assert _values(sm, arn) == [first], "the managed secret does not hold exactly the created key"
    desc = sm.describe_secret(SecretId=arn)
    assert desc.get("OwningService") == "bedrock-agentcore-identity", (
        f"OwningService was {desc.get('OwningService')!r}"
    )
    first_version = [v for v, stages in desc["VersionIdsToStages"].items() if "AWSCURRENT" in stages]
    assert len(first_version) == 1, f"expected one AWSCURRENT version, got {desc['VersionIdsToStages']!r}"

    updated = control.update_api_key_credential_provider(name=name, apiKey=second)
    assert updated["apiKeySecretArn"]["secretArn"] == arn, "the update moved the key to a different secret"

    assert _values(sm, arn) == [second], "AWSCURRENT does not hold exactly the updated key"
    assert _values(sm, arn, VersionStage="AWSPREVIOUS") == [first], (
        "AWSPREVIOUS does not hold exactly the original key"
    )
    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    assert stages.get(first_version[0]) == ["AWSPREVIOUS"], (
        f"the original version's stages became {stages.get(first_version[0])!r}"
    )
    assert sorted(s for v in stages.values() for s in v) == ["AWSCURRENT", "AWSPREVIOUS"], (
        f"the secret's version stages are {stages!r}"
    )

    control.delete_api_key_credential_provider(name=name)
    gone = _refused(lambda: control.get_api_key_credential_provider(name=name))
    assert gone[0] == "ResourceNotFoundException" and gone[1].startswith("ApiKeyCredentialProvider not found"), (
        f"reading the deleted provider gave {gone!r}"
    )

    deadline = time.monotonic() + 60.0
    while True:
        if sm.describe_secret(SecretId=arn).get("DeletedDate"):
            break
        if time.monotonic() > deadline:
            raise AssertionError("the managed secret was not marked for deletion within 60s of the delete")
        time.sleep(2.0)
    after = _refused(lambda: sm.get_secret_value(SecretId=arn))
    assert after == ("InvalidRequestException", _DELETED_MSG), f"reading the retired secret gave {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

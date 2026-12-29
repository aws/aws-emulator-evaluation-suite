"""create-security-config-existing-name-new-client-token-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-security-config-existing-name-new-client-token-rejected"
GROUP = "idempotency"
SERVICES = ["opensearchserverless"]

_HELD = {"groupAttribute": "departments", "userAttribute": "badge"}
_OFFERED = {"groupAttribute": "cohorts", "userAttribute": "handle"}


def _config_name(ctx) -> str:
    """A lowercase name of 3-32 characters that starts with a letter, as ConfigName requires."""
    raw = re.sub(r"[^a-z0-9-]+", "-", ctx.unique_name("sim2real-fedclash").lower())
    return re.sub(r"-{2,}", "-", raw)[:32].rstrip("-")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _assert_config_id(ctx, config_id: str, name: str) -> None:
    """An IAM federation config id is iamfederation/<account>/<config name>."""
    assert re.fullmatch(rf"iamfederation/{ctx.account}/{re.escape(name)}", config_id), (
        f"the config id is {len(config_id)} characters and is not iamfederation/<account>/<name>"
    )


def _delete_config(aoss, config_id: str) -> None:
    try:
        aoss.delete_security_config(id=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateSecurityConfig replayed with its clientToken answers the config it made, while the
    name under a new token is refused with ConflictException and changes nothing; once deleted, an
    update of the config is refused as not found and the name can be taken again.
    """
    aoss = ctx.client("opensearchserverless")
    name = _config_name(ctx)

    original = {"type": "iamfederation", "name": name, "iamFederationOptions": _HELD,
                "clientToken": str(uuid.uuid4())}
    held = aoss.create_security_config(**original)["securityConfigDetail"]
    config_id = held["id"]
    ctx.on_cleanup(lambda cid=config_id: _delete_config(aoss, cid))
    _assert_config_id(ctx, config_id, name)

    # The same request under its own clientToken is answered with the config it made.
    replay = aoss.create_security_config(**original)["securityConfigDetail"]
    assert (replay["id"], replay["configVersion"]) == (config_id, held["configVersion"]), (
        f"the replayed create answered {replay['id']!r} {replay['configVersion']!r}, the first "
        f"{config_id!r} {held['configVersion']!r}"
    )

    clash = {"type": "iamfederation", "name": name, "iamFederationOptions": _OFFERED,
             "clientToken": str(uuid.uuid4())}
    code, message = _refusal(lambda: aoss.create_security_config(**clash))
    expected = f"Policy with name {name} and type iamfederation already exists"
    assert (code, message) == ("ConflictException", expected), (
        f"a create of the held name under a new clientToken answered {code!r} {message!r}"
    )

    stored = aoss.get_security_config(id=config_id)["securityConfigDetail"]
    assert (stored["configVersion"], stored["iamFederationOptions"]) == (
        held["configVersion"], _HELD
    ), (
        f"after the refused create the config reads {stored['configVersion']!r} "
        f"{stored.get('iamFederationOptions')!r}, expected it unchanged"
    )

    aoss.delete_security_config(id=config_id)
    gone = _refusal(lambda: aoss.get_security_config(id=config_id))
    assert gone == ("ResourceNotFoundException",
                    f"Security config with id: {config_id} does not exist"), (
        f"the deleted config reads back {gone!r}"
    )

    dead = _refusal(lambda: aoss.update_security_config(
        id=config_id, configVersion=held["configVersion"], description="sim2real after delete"))
    assert dead == ("ResourceNotFoundException",
                    f"Policy with name {name} and type iamfederation is not found"), (
        f"an update of the deleted config answered {dead!r}"
    )

    retaken = aoss.create_security_config(**clash)["securityConfigDetail"]
    ctx.on_cleanup(lambda cid=retaken["id"]: _delete_config(aoss, cid))
    _assert_config_id(ctx, retaken["id"], name)
    now = aoss.get_security_config(id=retaken["id"])["securityConfigDetail"]
    assert now["iamFederationOptions"] == _OFFERED, (
        f"the config created on the freed name reads {now.get('iamFederationOptions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

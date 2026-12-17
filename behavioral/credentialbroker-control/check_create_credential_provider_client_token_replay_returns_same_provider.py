"""create-credential-provider-client-token-replay-returns-same-provider."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-credential-provider-client-token-replay-returns-same-provider"
GROUP = "idempotency"
SERVICES = ["credentialbroker-control"]


def _span(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 30.0))


def _is_absent(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _retire(delete, read, label: str) -> None:
    """Run ``delete`` and poll ``read`` until it answers not found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 15
    while not _is_absent(read):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still present 15 s after delete")
        time.sleep(2)


def _await_ready(read, seconds: float, label: str) -> dict:
    deadline = time.monotonic() + seconds
    while True:
        body = read()
        if body["status"] == "READY":
            return body
        if body["status"] == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{label} ended at {body['status']!r}, not READY")
        time.sleep(2)


def _refused(call) -> tuple[str, str]:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the create was accepted: {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Replaying CreateCredentialProvider with its clientToken and identical input returns the same
    provider and creates no second one; the same name under a new token is a conflict.
    """
    cb = ctx.client("credentialbroker-control")
    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbidem-"), clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    pool_id = pool["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _retire(
        lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pid),
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pid),
        "pool"))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id shape {pool_id!r}"
    _await_ready(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
                 _span(ctx, 180.0), "pool")

    name = ctx.unique_name("sim2real-cbidem-p-")
    token = str(uuid.uuid4())
    request = {
        "credentialProviderPoolIdentifier": pool_id,
        "name": name,
        "clientToken": token,
        "providerConfigurationInput": {
            "apiKeyConfiguration": {"apiKeySecretInput": {"apiKey": "replayed-sample-key"}}
        },
        "tags": {"sim2real": CHECK},
    }
    first = cb.create_credential_provider(**request)
    prov_id = first["credentialProviderId"]
    ctx.on_cleanup(lambda pv=prov_id, pid=pool_id: _retire(
        lambda: cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pid, credentialProviderIdentifier=pv),
        lambda: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pid, credentialProviderIdentifier=pv),
        "provider"))
    assert re.fullmatch(r"[a-z0-9]{1,64}", prov_id), f"provider id shape {prov_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{re.escape(pool_id)}/credentialprovider/{re.escape(prov_id)}",
        first["credentialProviderArn"],
    ), f"provider ARN shape {first['credentialProviderArn']!r}"
    secret = first["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+",
        secret["apiKeySecretArn"],
    ), f"managed secret ARN shape {secret['apiKeySecretArn']!r}"

    replay = cb.create_credential_provider(**request)
    for key in ("credentialProviderId", "credentialProviderArn", "createdAt", "name",
                "providerType"):
        assert replay[key] == first[key], (
            f"replay changed {key}: {first[key]!r} then {replay[key]!r}"
        )
    replay_secret = replay["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert replay_secret["apiKeySecretArn"] == secret["apiKeySecretArn"], (
        "the replay reported a different managed secret than the first create"
    )

    _await_ready(lambda: cb.get_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id),
        _span(ctx, 180.0), "provider")

    clash = _refused(lambda: cb.create_credential_provider(
        **{**request, "clientToken": str(uuid.uuid4())}))
    assert clash == ("ConflictException",
                     f"Credential provider [{name}] in pool [{pool_id}] already exists"), (
        f"a new token reusing the name gave {clash!r}"
    )

    pager = cb.get_paginator("list_credential_providers")
    deadline = time.monotonic() + _span(ctx, 120.0)
    while True:
        listed = [it for page in pager.paginate(credentialProviderPoolIdentifier=pool_id)
                  for it in page["items"]]
        if any(it["credentialProviderId"] == prov_id for it in listed):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the created provider never listed; {len(listed)} item(s) seen")
        time.sleep(2)
    # Several identical reads, so a duplicate the replay created that lists later is still caught.
    for _ in range(3):
        assert [it["credentialProviderId"] for it in listed] == [prov_id], (
            f"the pool lists {len(listed)} provider(s) after a create, its replay and a conflict; "
            f"expected exactly the one created"
        )
        time.sleep(2)
        listed = [it for page in pager.paginate(credentialProviderPoolIdentifier=pool_id)
                  for it in page["items"]]
    assert listed[0]["name"] == name, f"listed provider name {listed[0]['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

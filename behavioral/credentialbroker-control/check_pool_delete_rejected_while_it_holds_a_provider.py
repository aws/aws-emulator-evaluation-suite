"""pool-delete-rejected-while-it-holds-a-provider."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-delete-rejected-while-it-holds-a-provider"
GROUP = "dependency"
SERVICES = ["credentialbroker-control"]

_JSON_KEY = "token"
_GONE = "ResourceNotFoundException"
_ID = re.compile(r"[a-z0-9]{1,64}")
_PARTITION = r"(aws|aws-us-gov|aws-cn|aws-iso|aws-iso-b|aws-iso-e|aws-iso-f|aws-eusc)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _generic(message: str, pool_id: str) -> str:
    """``message`` with the pool's own id replaced by a placeholder, so only its stable text is compared."""
    return message.replace(f"[{pool_id}]", "[<pool>]")


def _wait_budget(ctx, floor_s: float = 60.0) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(result)``; raise naming the last answer when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last answer {result!r}")
        time.sleep(2)


def _until_gone(read, what: str, budget_s: float) -> tuple[str, str]:
    """Poll ``read()`` until it is refused as not found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return _GONE, exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable after {budget_s:.0f}s: {result!r}")
        time.sleep(2)


def _delete_provider_and_wait(cb, pool_id: str, provider_id: str) -> None:
    cb.delete_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
    )
    _until_gone(
        lambda: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        ),
        "provider deletion",
        180.0,
    )


def _delete_pool_and_wait(cb, pool_id: str) -> None:
    cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    _until_gone(
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
        "pool deletion",
        180.0,
    )


def _provider_ids(cb, pool_id: str, name: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"credentialProviderPoolIdentifier": pool_id, "nameContains": name}
    while True:
        page = cb.list_credential_providers(**kwargs)
        ids.update(item["credentialProviderId"] for item in page["items"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool that still holds a credential provider refuses deletion and stays READY; once the
    provider is deleted and gone, the identical pool delete is accepted and the pool disappears.
    """
    cb = ctx.client("credentialbroker-control")
    sm = ctx.client("secretsmanager")
    pool_name = ctx.unique_name("sim2real-behav-cbpool-")
    provider_name = ctx.unique_name("sim2real-behav-cbkey-")
    secret_name = ctx.unique_name("sim2real-behav-cbsecret-")

    secret_arn = sm.create_secret(
        Name=secret_name,
        SecretString=json.dumps({_JSON_KEY: uuid.uuid4().hex}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=secret_arn: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    sm.put_resource_policy(
        SecretId=secret_arn,
        ResourcePolicy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "credentialbroker.amazonaws.com"},
                        "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                        "Resource": "*",
                        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
                    }
                ],
            }
        ),
    )

    pool = cb.create_credential_provider_pool(name=pool_name, tags={"sim2real": CHECK})
    pool_id = pool["credentialProviderPoolId"]
    assert _ID.fullmatch(pool_id), f"pool id has shape {len(pool_id)} chars, not [a-z0-9]{{1,64}}"
    pool_arn = f"arn:{_PARTITION}:credentialbroker:{re.escape(ctx.region)}:{ctx.account}:credentialproviderpool/{pool_id}"
    assert re.fullmatch(pool_arn, pool["credentialProviderPoolArn"]), (
        "the pool ARN does not name this Region, this account and the returned pool id"
    )
    ctx.on_cleanup(_teardown(lambda pid=pool_id: _delete_pool_and_wait(cb, pid), _GONE))
    ready_pool = _until(
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
        lambda r: r["status"] == "READY",
        "pool READY",
        _wait_budget(ctx),
    )
    assert ready_pool["name"] == pool_name, f"pool name read back as {ready_pool['name']!r}"

    provider = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=provider_name,
        providerConfigurationInput={
            "apiKeyConfiguration": {
                "apiKeySecretInput": {
                    "apiKeySecretReference": {"secretId": secret_arn, "jsonKey": _JSON_KEY}
                }
            }
        },
    )
    provider_id = provider["credentialProviderId"]
    assert _ID.fullmatch(provider_id), f"provider id has shape {len(provider_id)} chars, not [a-z0-9]{{1,64}}"
    assert provider["credentialProviderPoolId"] == pool_id, "the created provider names a different pool"
    assert re.fullmatch(f"{pool_arn}/credentialprovider/{provider_id}", provider["credentialProviderArn"]), (
        "the provider ARN is not its pool's ARN followed by /credentialprovider/ and the provider id"
    )
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id, vid=provider_id: _delete_provider_and_wait(cb, pid, vid), _GONE)
    )
    ready = _until(
        lambda: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        ),
        lambda r: r["status"] == "READY",
        "provider READY",
        _wait_budget(ctx),
    )
    assert ready["name"] == provider_name, f"provider name read back as {ready['name']!r}"
    assert ready["providerType"] == "API_KEY", f"providerType was {ready['providerType']!r}"
    secret_out = ready["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert secret_out["apiKeySecretSource"] == "EXTERNAL", (
        f"a referenced secret reported source {secret_out['apiKeySecretSource']!r}, expected EXTERNAL"
    )
    assert secret_out["apiKeySecretArn"] == secret_arn, "the provider names a different secret"
    assert secret_out.get("apiKeySecretJsonKey") == _JSON_KEY, (
        f"jsonKey read back as {secret_out.get('apiKeySecretJsonKey')!r}, expected {_JSON_KEY!r}"
    )
    assert provider_id in _provider_ids(cb, pool_id, provider_name), (
        "the new provider is missing from ListCredentialProviders filtered to its name"
    )
    untagged = cb.list_tags_for_resource(resourceArn=ready["credentialProviderArn"])["tags"]
    assert untagged == {}, f"a provider created without tags listed tags {untagged!r}"

    got = _refusal(lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id))
    assert (got[0], _generic(got[1], pool_id)) == (
        "ConflictException",
        "Cannot delete CredentialProviderPool [<pool>]: child providers exist",
    ), f"deleting a pool that holds a provider answered {got[0]!r} {_generic(got[1], pool_id)!r}"
    still = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert still["status"] == "READY", f"the refused delete left the pool {still['status']!r}"
    kept = cb.get_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
    )
    assert kept["status"] == "READY", f"the refused delete left the provider {kept['status']!r}"

    _delete_provider_and_wait(cb, pool_id, provider_id)
    assert provider_id not in _provider_ids(cb, pool_id, provider_name), (
        "a deleted provider is still listed in its pool"
    )

    accepted = cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert accepted["status"] == "DELETING", f"the accepted delete answered {accepted['status']!r}"
    gone = _until_gone(
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
        "pool deletion",
        _wait_budget(ctx),
    )
    assert (gone[0], _generic(gone[1], pool_id)) == (_GONE, "CredentialProviderPool [<pool>] not found"), (
        f"reading the deleted pool answered {gone[0]!r} {_generic(gone[1], pool_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

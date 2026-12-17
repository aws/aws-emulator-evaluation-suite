"""pool-delete-refused-while-provider-exists."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-delete-refused-while-provider-exists"
GROUP = "credential-provider-pools"
SERVICES = ["credentialbroker-control"]

_TAG = {"sim2real": "pool-delete-refused-while-provider-exists"}
_NOT_FOUND = "ResourceNotFoundException"


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _state(read) -> str:
    """The ``status`` ``read()`` reports, or "GONE" once it answers not-found."""
    try:
        return read()["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NOT_FOUND:
            raise
        return "GONE"


def _settle(ctx, read, want: str, what: str) -> None:
    """Poll ``read()`` until its state is ``want``; FAILED or the deadline raises."""
    deadline = time.monotonic() + max(20.0, min(240.0, _left(ctx, 300.0) - 30.0))
    while True:
        seen = _state(read)
        if seen == want:
            return
        if seen == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"{what} is {seen!r}; it never became {want!r}")
        time.sleep(2)


def _refused(fn):
    """(code, message, reason) of the refusal ``fn()`` raises; success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"),
                exc.response.get("reason"))
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


def _message_reads(message, opening: str, closing: str, pool_id: str) -> None:
    """The refusal text starts with ``opening``, ends with ``closing`` and names the pool."""
    shaped = isinstance(message, str) and message.startswith(opening) and message.endswith(closing)
    assert shaped and f"[{pool_id}]" in message, (
        f"refusal message {message!r} is not {opening!r}...{closing!r} naming the pool"
    )


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A pool that still holds a provider refuses deletion as a state conflict and keeps both
    usable; once the provider's asynchronous delete finishes, the identical pool delete succeeds.
    """
    cb = ctx.client("credentialbroker-control")
    pool_id = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-behav-cbpool-"), tags=_TAG
    )["credentialProviderPoolId"]

    def read_pool():
        return cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)

    def delete_pool():
        return cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)

    def _remove_pool() -> None:
        delete_pool()
        _settle(ctx, read_pool, "GONE", "the pool after its delete")

    ctx.on_cleanup(_teardown(_remove_pool, _NOT_FOUND))
    _settle(ctx, read_pool, "READY", "the new pool")

    provider_id = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=ctx.unique_name("sim2real-behav-cbkey-"),
        providerConfigurationInput={
            "apiKeyConfiguration": {"apiKeySecretInput": {"apiKey": "example-key-1c9e47a05d"}}
        },
        tags=_TAG,
    )["credentialProviderId"]

    def read_provider():
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        )

    def _remove_provider() -> None:
        cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        )
        _settle(ctx, read_provider, "GONE", "the provider after its delete")

    ctx.on_cleanup(_teardown(_remove_provider, _NOT_FOUND))
    _settle(ctx, read_provider, "READY", "the new provider")

    code, message, reason = _refused(delete_pool)
    assert code == "ConflictException", f"deleting a pool that holds a provider gave {code!r}"
    _message_reads(message, "Cannot delete CredentialProviderPool [", "]: child providers exist",
                   pool_id)
    assert reason == "RESOURCE_STATE_CONFLICT", f"the conflict reason was {reason!r}"

    pool_after, provider_after = _state(read_pool), _state(read_provider)
    assert (pool_after, provider_after) == ("READY", "READY"), (
        f"after the refused delete the pool is {pool_after!r} and its provider {provider_after!r}"
    )

    _remove_provider()
    accepted = delete_pool()
    assert (accepted["credentialProviderPoolId"], accepted["status"]) == (pool_id, "DELETING"), (
        f"the pool delete once empty answered {accepted['credentialProviderPoolId']!r} "
        f"/ {accepted['status']!r}"
    )
    _settle(ctx, read_pool, "GONE", "the emptied pool after its delete")
    code, message, _ = _refused(read_pool)
    assert code == _NOT_FOUND, f"reading the deleted pool gave {code!r}"
    _message_reads(message, "CredentialProviderPool [", "] not found", pool_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""api-key-provider-duplicate-name-in-pool-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-provider-duplicate-name-in-pool-rejected"
GROUP = "credential-providers"
SERVICES = ["credentialbroker-control"]

_TAG = {"sim2real": "api-key-provider-duplicate-name-in-pool-rejected"}
_NOT_FOUND = "ResourceNotFoundException"


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(code, message, reason) of the ClientError ``fn()`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), exc.response.get("reason")
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _expect_message(message, head: str, tail: str, *names: str) -> None:
    """The refusal text opens with ``head``, closes with ``tail`` and names each of ``names``."""
    ok = isinstance(message, str) and message.startswith(head) and message.endswith(tail)
    assert ok and all(n in message for n in names), (
        f"refusal message {message!r} does not read {head!r}...{tail!r} naming the resource"
    )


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


def _wait(ctx, read, want: str, what: str, floor_s: float = 20.0) -> None:
    """Poll ``read()`` until it returns ``want`` (or not-found when ``want`` is "GONE")."""
    deadline = time.monotonic() + max(floor_s, min(240.0, _left(ctx, 300.0) - 30.0))
    last = None
    while True:
        try:
            last = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
            last = "GONE"
        if last == want:
            return
        if last == "FAILED":
            raise AssertionError(f"{what} reached FAILED while waiting for {want}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {last!r}, never reached {want!r}")
        time.sleep(2)


def _listed_ids(cb, pool_id: str, name: str) -> list[str]:
    """Ids of the providers in ``pool_id`` whose name contains ``name``, across every page."""
    ids: list[str] = []
    kwargs = {"credentialProviderPoolIdentifier": pool_id, "nameContains": name}
    while True:
        page = cb.list_credential_providers(**kwargs)
        ids.extend(i["credentialProviderId"] for i in page["items"] if i["name"] == name)
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second provider under a name a live provider holds in the same pool is refused as a
    conflict and adds nothing; once the holder's asynchronous delete finishes, the identical
    request succeeds with a new identifier while the old one stays not-found.
    """
    cb = ctx.client("credentialbroker-control")
    pool_name = ctx.unique_name("sim2real-behav-cbpool-")
    name = ctx.unique_name("sim2real-behav-cbkey-")

    pool = cb.create_credential_provider_pool(name=pool_name, tags=_TAG)
    pool_id = pool["credentialProviderPoolId"]

    def _drop_pool(pid=pool_id) -> None:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pid)
        _wait(ctx, lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pid),
              "GONE", "pool delete")

    ctx.on_cleanup(_teardown(_drop_pool, _NOT_FOUND))
    _wait(ctx, lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
          "READY", "pool")

    def _create():
        return cb.create_credential_provider(
            credentialProviderPoolIdentifier=pool_id,
            name=name,
            providerConfigurationInput={
                "apiKeyConfiguration": {"apiKeySecretInput": {"apiKey": "example-key-8b31d0c6e2"}}
            },
            tags=_TAG,
        )

    def _drop_provider(pid: str) -> None:
        cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=pid
        )
        _wait(ctx, lambda: _get(pid), "GONE", "provider delete")

    def _get(pid: str):
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=pid
        )

    first = _create()
    first_id = first["credentialProviderId"]
    ctx.on_cleanup(_teardown(lambda pid=first_id: _drop_provider(pid), _NOT_FOUND))
    _wait(ctx, lambda: _get(first_id), "READY", "first provider")
    assert first["name"] == name, f"create echoed name {first['name']!r}, expected {name!r}"

    code, message, reason = _refusal(_create)
    assert code == "ConflictException", f"a duplicate name in the pool gave {code!r}"
    assert reason == "RESOURCE_ALREADY_EXISTS", f"conflict reason was {reason!r}"
    _expect_message(message, "Credential provider [", "] already exists", f"[{name}] in pool [")

    listed = _listed_ids(cb, pool_id, name)
    assert listed == [first_id], (
        f"after the refused create the pool lists {len(listed)} provider(s) named {name!r}, "
        f"expected only the first"
    )

    _drop_provider(first_id)
    code, message, _ = _refusal(lambda: _get(first_id))
    assert code == _NOT_FOUND, f"reading the deleted provider gave {code!r}"
    _expect_message(message, "CredentialProvider [", "]", f"[{first_id}] not found in pool [")

    second = _create()
    second_id = second["credentialProviderId"]
    ctx.on_cleanup(_teardown(lambda pid=second_id: _drop_provider(pid), _NOT_FOUND))
    assert second_id != first_id, "the re-created provider reused the deleted provider's id"
    _wait(ctx, lambda: _get(second_id), "READY", "re-created provider")
    got = _get(second_id)
    assert (got["name"], got["providerType"]) == (name, "API_KEY"), (
        f"re-created provider reads back as {got['name']!r} / {got['providerType']!r}"
    )

    code, message, _ = _refusal(lambda: _get(first_id))
    assert code == _NOT_FOUND, f"the deleted provider's id answered {code!r} once its name was reused"
    _expect_message(message, "CredentialProvider [", "]", f"[{first_id}] not found in pool [")

    deadline = time.monotonic() + max(20.0, min(60.0, _left(ctx, 300.0) - 30.0))
    while True:
        listed = _listed_ids(cb, pool_id, name)
        if listed == [second_id]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the pool lists {len(listed)} provider(s) named {name!r}, expected only the new one"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

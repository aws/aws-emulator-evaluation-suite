"""list-credential-providers-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-credential-providers-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["credentialbroker-control"]

PROVIDER_COUNT = 3


def _allowance(ctx, most: float) -> float:
    left = ctx.time_left()
    return most if left is None else max(10.0, min(most, left - 40.0))


def _until_not_found(read, budget_s: float, what: str) -> None:
    end = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} still readable after its delete")
        time.sleep(2)


def _delete_pool(cb, pool_id: str) -> None:
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_not_found(
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
        15.0, "pool",
    )


def _delete_provider(cb, pool_id: str, provider_id: str) -> None:
    try:
        cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_not_found(
        lambda: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        ),
        15.0, "provider",
    )


def _ready(read, budget_s: float, what: str) -> None:
    end = time.monotonic() + budget_s
    while True:
        status = read()["status"]
        if status == "READY":
            return
        if status == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"{what} stopped at status {status!r} instead of READY")
        time.sleep(2)


def _walk(cb, pool_id: str, size: int) -> list[list[str]]:
    """Every page of ListCredentialProviders at ``maxResults=size``, as lists of provider ids."""
    pages: list[list[str]] = []
    token = None
    for _ in range(PROVIDER_COUNT * 4):
        kwargs = {"credentialProviderPoolIdentifier": pool_id, "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        page = cb.list_credential_providers(**kwargs)
        ids = [it["credentialProviderId"] for it in page["items"]]
        assert len(ids) <= size, f"a maxResults={size} page held {len(ids)} items"
        pages.append(ids)
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"maxResults={size} paging did not end after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging a pool's providers one or two at a time yields, joined, exactly the unpaged listing:
    every provider once and none twice.
    """
    cb = ctx.client("credentialbroker-control")
    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbpage-"), clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    pool_id = pool["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(cb, pid))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id shape {pool_id!r}"
    _ready(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
           _allowance(ctx, 180.0), "pool")

    made: list[str] = []
    for n in range(PROVIDER_COUNT):
        resp = cb.create_credential_provider(
            credentialProviderPoolIdentifier=pool_id,
            name=ctx.unique_name(f"sim2real-cbpage{n}-"),
            clientToken=str(uuid.uuid4()),
            providerConfigurationInput={
                "apiKeyConfiguration": {"apiKeySecretInput": {"apiKey": f"sample-api-key-{n}"}}
            },
            tags={"sim2real": CHECK},
        )
        prov_id = resp["credentialProviderId"]
        ctx.on_cleanup(lambda pv=prov_id, pid=pool_id: _delete_provider(cb, pid, pv))
        assert re.fullmatch(r"[a-z0-9]{1,64}", prov_id), f"provider id shape {prov_id!r}"
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
            rf":credentialproviderpool/{re.escape(pool_id)}/credentialprovider/{re.escape(prov_id)}",
            resp["credentialProviderArn"],
        ), f"provider ARN shape {resp['credentialProviderArn']!r}"
        made.append(prov_id)
    for prov_id in made:
        _ready(lambda pv=prov_id: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=pv),
            _allowance(ctx, 180.0), "provider")

    end = time.monotonic() + _allowance(ctx, 120.0)
    while True:
        whole = [it["credentialProviderId"] for it in
                 cb.list_credential_providers(credentialProviderPoolIdentifier=pool_id)["items"]]
        if sorted(whole) == sorted(made):
            break
        if time.monotonic() > end:
            raise AssertionError(f"unpaged list held {len(whole)} id(s), expected {len(made)}")
        time.sleep(2)

    for size in (1, 2):
        pages = _walk(cb, pool_id, size)
        joined = [pid for page in pages for pid in page]
        assert len(joined) == len(set(joined)), (
            f"maxResults={size}: a provider appeared on two pages ({len(joined)} rows, "
            f"{len(set(joined))} distinct)"
        )
        assert sorted(joined) == sorted(whole), (
            f"maxResults={size}: pages joined to {len(joined)} id(s) over {len(pages)} page(s), "
            f"unpaged list has {len(whole)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

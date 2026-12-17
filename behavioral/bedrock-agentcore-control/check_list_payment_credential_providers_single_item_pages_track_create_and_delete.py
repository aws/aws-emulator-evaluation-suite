"""list-payment-credential-providers-single-item-pages-track-create-and-delete."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from behavioral_harness import tags

CHECK = "list-payment-credential-providers-single-item-pages-track-create-and-delete"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_PROVIDERS = 3


def _coinbase_config(label: str) -> dict:
    """A CoinbaseCDP configuration with freshly generated Ed25519 API and P-256 wallet keys."""
    signer = ed25519.Ed25519PrivateKey.generate()
    seed = signer.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    wallet = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {
        "coinbaseCdpConfiguration": {
            "apiKeyId": f"paging-key-{label}",
            "apiKeySecret": base64.b64encode(seed + public).decode("ascii"),
            "walletSecret": base64.b64encode(wallet).decode("ascii"),
        }
    }


def _provider_name(ctx, stem: str) -> str:
    raw = ctx.unique_name(f"sim2real-{stem}")
    return "".join(c if (c.isalnum() or c in "-_") else "-" for c in raw)[:128]


def _walk(ctx, client, page_size: int) -> tuple[list[str], int]:
    """Every provider name over a full nextToken walk, in page order, and the page count."""
    names: list[str] = []
    pages = 0
    token = None
    seen: set[str] = set()
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(5.0, min(300.0, left - 30.0)))
    while True:
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = client.list_payment_credential_providers(**kwargs)
        pages += 1
        items = page["credentialProviders"]
        assert len(items) <= page_size, f"a page of size {page_size} held {len(items)} items"
        names.extend(item["name"] for item in items)
        token = page.get("nextToken")
        if not token:
            return names, pages
        assert token not in seen, f"page {pages} returned a nextToken an earlier page already returned"
        seen.add(token)
        assert time.monotonic() < deadline, f"the walk had not ended after {pages} pages"


def _walk_until(ctx, client, page_size: int, settled, timeout_s: float = 90.0) -> list[str]:
    deadline = time.monotonic() + timeout_s
    while True:
        names, _ = _walk(ctx, client, page_size)
        if settled(names):
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never settled; last walk held {len(names)} names")
        time.sleep(2)


def _delete_provider(client, name: str) -> None:
    try:
        client.delete_payment_credential_provider(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Single-item pages of ListPaymentCredentialProviders list each own provider exactly once, as
    the full-size listing does, and a deleted provider leaves every later walk while the rest stay.
    """
    client = ctx.client("bedrock-agentcore-control")
    own: list[str] = []
    arns: dict[str, str] = {}
    for i in range(_PROVIDERS):
        name = _provider_name(ctx, f"pcp-page{i}-")
        made = client.create_payment_credential_provider(
            name=name,
            credentialProviderVendor="CoinbaseCDP",
            providerConfigurationInput=_coinbase_config(str(i)),
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda n=name: _delete_provider(client, n))
        own.append(name)
        arns[name] = made["credentialProviderArn"]

    single = _walk_until(ctx, client, 1, lambda names: all(n in names for n in own))
    mine = [n for n in single if n in own]
    assert sorted(mine) == sorted(own), f"single-item pages listed own providers {mine!r}, expected {own!r}"
    assert len(single) == len(set(single)), (
        f"single-item pages repeated {sorted(n for n in set(single) if single.count(n) > 1)!r}"
    )

    full = _walk_until(ctx, client, 20, lambda names: all(n in names for n in own))
    assert sorted(n for n in full if n in own) == sorted(own), (
        f"full-size pages listed own providers {[n for n in full if n in own]!r}, expected {own!r}"
    )

    page = client.list_payment_credential_providers(maxResults=20)
    by_name = {item["name"]: item for item in page["credentialProviders"]}
    token = page.get("nextToken")
    while token:
        page = client.list_payment_credential_providers(maxResults=20, nextToken=token)
        by_name.update({item["name"]: item for item in page["credentialProviders"]})
        token = page.get("nextToken")
    for name in own:
        item = by_name[name]
        assert item["credentialProviderArn"] == arns[name], (
            f"listed ARN for {name!r} differs from the one CreatePaymentCredentialProvider returned"
        )
        assert item["credentialProviderVendor"] == "CoinbaseCDP", (
            f"listed vendor for {name!r} was {item['credentialProviderVendor']!r}"
        )

    gone = own[1]
    live = client.get_payment_credential_provider(name=gone)
    assert (live["name"], live["credentialProviderArn"]) == (gone, arns[gone]), (
        f"GetPaymentCredentialProvider before the delete named {live['name']!r} with another ARN than the create"
    )
    client.delete_payment_credential_provider(name=gone)
    kept = [n for n in own if n != gone]
    after = _walk_until(ctx, client, 1, lambda names: gone not in names and all(n in names for n in kept))
    assert sorted(n for n in after if n in own) == sorted(kept), (
        f"after the delete single-item pages listed own providers {[n for n in after if n in own]!r}"
    )

    code, message = _refusal(lambda: client.get_payment_credential_provider(name=gone))
    assert (code, message) == ("ResourceNotFoundException", "PaymentCredentialProvider not found"), (
        f"reading the deleted provider gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

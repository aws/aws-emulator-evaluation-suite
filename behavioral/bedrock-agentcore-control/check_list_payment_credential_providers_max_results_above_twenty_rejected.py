"""list-payment-credential-providers-max-results-above-twenty-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from behavioral_harness import tags

CHECK = "list-payment-credential-providers-max-results-above-twenty-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_PAGE_LIMIT = 20


def _keys() -> tuple[str, str]:
    """Base64 Ed25519 seed-plus-public API secret and base64 PKCS8 P-256 wallet secret."""
    api = ed25519.Ed25519PrivateKey.generate()
    raw = api.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ) + api.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    wallet = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return base64.b64encode(raw).decode("ascii"), base64.b64encode(wallet).decode("ascii")


def _failure(fn) -> tuple[str, str]:
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _names_at(client, size: int) -> list[str]:
    names: list[str] = []
    kwargs = {"maxResults": size}
    for _ in range(50):
        page = client.list_payment_credential_providers(**kwargs)
        assert len(page["credentialProviders"]) <= size, (
            f"maxResults={size} returned {len(page['credentialProviders'])} items"
        )
        names.extend(p["name"] for p in page["credentialProviders"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListPaymentCredentialProviders kept returning nextToken after 50 pages")


def _gone(client, name: str) -> None:
    try:
        client.delete_payment_credential_provider(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPaymentCredentialProviders serves maxResults=20, its documented ceiling, and refuses 21
    with ValidationException; the refused page size returns nothing and the provider still lists.
    """
    client = ctx.client("bedrock-agentcore-control")
    name = "".join(c if c.isalnum() or c in "-_" else "-" for c in ctx.unique_name("sim2real-pcpmax-"))
    api_secret, wallet_secret = _keys()
    client.create_payment_credential_provider(
        name=name,
        credentialProviderVendor="CoinbaseCDP",
        providerConfigurationInput={
            "coinbaseCdpConfiguration": {
                "apiKeyId": "page-ceiling-key",
                "apiKeySecret": api_secret,
                "walletSecret": wallet_secret,
            }
        },
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _gone(client, name))

    deadline = time.monotonic() + 60
    while name not in (listed := _names_at(client, _PAGE_LIMIT)):
        assert time.monotonic() < deadline, f"maxResults={_PAGE_LIMIT} walks never listed the new provider"
        time.sleep(2)
    assert listed.count(name) == 1, f"the provider appeared {listed.count(name)} times at the ceiling"

    got = _failure(lambda: client.list_payment_credential_providers(maxResults=_PAGE_LIMIT + 1))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_PAGE_LIMIT}",
    )
    assert got == expected, f"maxResults=21 answered {got!r}, expected {expected!r}"

    again = _names_at(client, _PAGE_LIMIT)
    assert name in again, "after the refused page size the provider no longer lists at maxResults=20"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

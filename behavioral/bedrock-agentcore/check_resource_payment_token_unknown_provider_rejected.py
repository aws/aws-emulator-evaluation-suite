"""resource-payment-token-unknown-provider-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-payment-token-unknown-provider-rejected"
GROUP = "identity"
SERVICES = ["bedrock-agentcore"]

_TOKEN_REQUEST = {
    "coinbaseCdpTokenRequest": {"requestMethod": "GET", "requestPath": "/platform/v2/evm/accounts"}
}


def _error(fn):
    """The (code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A workload token that reads its own API-key provider's secret back is refused a payment
    token, ResourceNotFoundException, for a provider name with no payment provider behind it.
    No token is minted: that needs a vendor payment provider outside the account.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    workload = ctx.unique_name("sim2real-behav-wl-")
    control.create_workload_identity(name=workload, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: control.delete_workload_identity(name=workload), "ResourceNotFoundException"
    ))

    provider = ctx.unique_name("sim2real-behav-key-")
    api_key = "sim2real-" + secrets.token_hex(16)
    control.create_api_key_credential_provider(
        name=provider, apiKey=api_key, tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(
        lambda: control.delete_api_key_credential_provider(name=provider),
        "ResourceNotFoundException",
    ))

    token = data.get_workload_access_token(workloadName=workload)["workloadAccessToken"]

    read_back = data.get_resource_api_key(
        workloadIdentityToken=token, resourceCredentialProviderName=provider
    )["apiKey"]
    assert read_back == api_key, (
        f"the token read back a {len(read_back)}-character key that is not the one stored"
    )

    unknown = ctx.unique_name("sim2real-behav-nopay-")
    got = _error(lambda: data.get_resource_payment_token(
        workloadIdentityToken=token,
        resourceCredentialProviderName=unknown,
        paymentTokenRequest=_TOKEN_REQUEST,
    ))
    assert got == ("ResourceNotFoundException", "Resource Credential Provider not found"), (
        f"a payment token for a provider name nothing was created under answered {got!r}"
    )

    other_kind = _error(lambda: data.get_resource_payment_token(
        workloadIdentityToken=token,
        resourceCredentialProviderName=provider,
        paymentTokenRequest=_TOKEN_REQUEST,
    ))
    assert other_kind == ("ResourceNotFoundException", "Resource Credential Provider not found"), (
        f"a payment token naming an API-key provider answered {other_kind!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

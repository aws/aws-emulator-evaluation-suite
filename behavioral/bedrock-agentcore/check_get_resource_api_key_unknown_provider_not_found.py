"""get-resource-api-key-unknown-provider-not-found."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-api-key-unknown-provider-not-found"
GROUP = "identity-credentials"
SERVICES = ["bedrock-agentcore"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With one valid workload token, GetResourceApiKey returns the stored key of a registered API key
    provider and refuses a provider name never registered, and the same one once deleted, with
    ResourceNotFoundException.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    workload = ctx.unique_name("sim2real-rak-wi-")
    control.create_workload_identity(name=workload, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: control.delete_workload_identity(name=workload),
                             "ResourceNotFoundException"))

    provider = ctx.unique_name("sim2real-rak-p-")
    stored = f"sim2real-{uuid.uuid4().hex}"
    control.create_api_key_credential_provider(name=provider, apiKey=stored, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: control.delete_api_key_credential_provider(name=provider),
                             "ResourceNotFoundException"))

    token = data.get_workload_access_token(workloadName=workload)["workloadAccessToken"]

    fetched = data.get_resource_api_key(workloadIdentityToken=token,
                                        resourceCredentialProviderName=provider)["apiKey"]
    assert fetched == stored, "positive control: the registered provider's key did not come back"

    missing = ctx.unique_name("sim2real-rak-none-")
    refused = _error(lambda: data.get_resource_api_key(workloadIdentityToken=token,
                                                       resourceCredentialProviderName=missing))
    expected = ("ResourceNotFoundException", "Resource Credential Provider not found")
    assert refused == expected, f"expected {expected!r} for an unregistered provider, got {refused!r}"

    control.delete_api_key_credential_provider(name=provider)
    after = _error(lambda: data.get_resource_api_key(workloadIdentityToken=token,
                                                     resourceCredentialProviderName=provider))
    assert after == expected, f"expected {expected!r} once the provider is deleted, got {after!r}"
    gone = _error(lambda: control.get_api_key_credential_provider(name=provider))
    assert gone[0] == "ResourceNotFoundException", (
        f"GetApiKeyCredentialProvider after delete should be ResourceNotFoundException, got {gone!r}"
    )


def _error(fn):
    """The (code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""list-identity-providers-unknown-filter-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-identity-providers-unknown-filter-attribute-rejected"
GROUP = "error-semantics"
SERVICES = ["license-manager-user-subscriptions"]

_SLR_SERVICE = "license-manager-user-subscriptions.amazonaws.com"


def _refusal(call):
    """The (code, message) a refused call returns; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _service_role_ready(ctx, lmus) -> None:
    """Create the service's linked role when it is absent and wait, a bounded number of reads,
    until the service stops refusing calls for its absence."""
    iam = ctx.client("iam")
    try:
        iam.create_service_linked_role(AWSServiceName=_SLR_SERVICE)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise
    for attempt in range(10):
        try:
            lmus.list_identity_providers(MaxResults=1)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("the service still reports its linked role absent after 10 bounded reads")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListIdentityProviders refuses a filter on an attribute it does not define, naming that
    attribute; the same filter on the documented Product attribute is accepted, which shows only
    that the call is accepted, not which providers it returns."""
    lmus = ctx.client("license-manager-user-subscriptions")
    _service_role_ready(ctx, lmus)

    product = "REMOTE_DESKTOP_SERVICES"
    accepted = lmus.list_identity_providers(
        Filters=[{"Attribute": "Product", "Operation": "Equals", "Value": product}]
    )
    assert isinstance(accepted.get("IdentityProviderSummaries"), list), (
        "a filter on the Product attribute was not answered with a provider list"
    )

    bogus = "ProviderColour"
    code, message = _refusal(
        lambda: lmus.list_identity_providers(
            Filters=[{"Attribute": bogus, "Operation": "Equals", "Value": product}]
        )
    )
    assert code == "ValidationException", f"an undefined filter attribute gave code {code!r}"
    assert message == f"Invalid Filter attribute {bogus}", (
        f"an undefined filter attribute was refused with {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

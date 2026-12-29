"""tag-resource-never-created-identity-provider-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-never-created-identity-provider-rejected"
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


def _listed_arns(ctx, lmus) -> set:
    """Every identity-provider ARN the account lists, paged until the token runs out."""
    arns = set()
    token = None
    while (ctx.time_left() or 900.0) > 60:
        page = lmus.list_identity_providers(**({"NextToken": token} if token else {}))
        arns.update(s.get("IdentityProviderArn") for s in page["IdentityProviderSummaries"])
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError("ListIdentityProviders was still paging when the check's time ran out")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource naming a well-formed identity-provider ARN that was never registered is refused
    as an unknown resource, unlike a value that is not ARN syntax, and the refusal leaves nothing
    behind: ListTagsForResource answers as it did before and ListIdentityProviders does not list it."""
    lmus = ctx.client("license-manager-user-subscriptions")
    _service_role_ready(ctx, lmus)

    provider_id = ctx.unique_name("sim2real-ghost-idp-")
    arn = (
        f"arn:aws:license-manager-user-subscriptions:{ctx.region}:{ctx.account}:"
        f"identity-provider/{provider_id}"
    )
    # The bare id is not ARN syntax at all: the service parses it as a bad ARN, not an unknown one.
    malformed = _refusal(lambda: lmus.tag_resource(ResourceArn=provider_id, Tags={"sim2real-owner": provider_id}))
    assert malformed == ("BadRequestException", "Invalid input resource arn: bad syntax"), (
        f"TagResource on a value that is not an ARN gave {malformed!r}"
    )

    before = _listed_arns(ctx, lmus)
    assert arn not in before, "a provider ARN built from a fresh unique id is already listed"
    read_before = _refusal(lambda: lmus.list_tags_for_resource(ResourceArn=arn))
    assert read_before == ("BadRequestException", "Invalid input resource arn"), (
        f"before TagResource, ListTagsForResource on the unregistered ARN gave {read_before!r}"
    )

    refused = _refusal(lambda: lmus.tag_resource(ResourceArn=arn, Tags={"sim2real-owner": provider_id}))
    assert refused == ("BadRequestException", "Invalid input resource arn"), (
        f"TagResource on an unregistered provider gave {refused!r}"
    )
    assert refused != malformed, "an unregistered ARN and a value that is not an ARN were refused alike"

    read_after = _refusal(lambda: lmus.list_tags_for_resource(ResourceArn=arn))
    assert read_after == read_before, (
        f"after the refused TagResource, ListTagsForResource gave {read_after!r}, before it {read_before!r}"
    )

    after = _listed_arns(ctx, lmus)
    assert arn not in after, "the refused TagResource made the provider ARN appear in ListIdentityProviders"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

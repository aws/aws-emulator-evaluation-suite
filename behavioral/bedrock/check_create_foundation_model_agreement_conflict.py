"""create-foundation-model-agreement-conflict."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-foundation-model-agreement-conflict"
GROUP = "error-semantics"
SERVICES = ["bedrock"]

# Marketplace models that require an explicit EULA acceptance; they are only probed for
# offers, never invoked. The first one with an outstanding offer is used, so the check
# adapts to whatever the account has already agreed to.
_CANDIDATE_MODEL_IDS = [
    "anthropic.claude-v2",  # eol-subject: only probed for an agreement offer
    "anthropic.claude-3-sonnet-20240229-v1:0",  # eol-subject: only probed for an agreement offer
    "anthropic.claude-3-haiku-20240307-v1:0",  # eol-subject: only probed for an agreement offer
    "meta.llama3-70b-instruct-v1:0",  # eol-subject: only probed for an agreement offer
    "cohere.command-text-v14",  # eol-subject: only probed for an agreement offer
    "ai21.j2-ultra-v1",  # eol-subject: only probed for an agreement offer
]


# sweep:never — its expected refusal comes from the account's model-access state, so it needs a prerequisite a new account does not have
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """CreateFoundationModelAgreement is refused with AccessDeniedException naming the Agreement
    API, while ListFoundationModelAgreementOffers keeps listing an offer for the model, so the
    denial is specific to the mutating call and changes no agreement availability."""
    bedrock = ctx.client("bedrock")
    model_id, offer_token = _find_model_with_offer(bedrock)
    if model_id is None:
        raise AssertionError(
            "no candidate marketplace model in this account/region currently has an "
            "outstanding agreement offer; the positive control (the read side of the "
            "Agreement surface) has nothing to exercise without one"
        )

    # positive control: the read side of the same marketplace surface is healthy.
    # _find_model_with_offer already proved list_foundation_model_agreement_offers
    # succeeds and returns a real offer; a second independent read confirms that
    # is stable, not a one-off. Each call mints a fresh encrypted offerToken (real
    # AWS never returns the same bytes twice), so the invariant is presence of an
    # outstanding offer, never token-string equality.
    offers_before = _offer_tokens(bedrock, model_id)
    assert offers_before, (
        f"expected {model_id!r} to still show an outstanding agreement offer on a "
        f"second independent read, got {offers_before!r}"
    )
    availability_before = _availability_fields(bedrock, model_id)

    code, message = _error_code_and_message(
        lambda: bedrock.create_foundation_model_agreement(offerToken=offer_token, modelId=model_id)
    )
    assert code == "AccessDeniedException", (
        f"expected CreateFoundationModelAgreement to be refused with "
        f"AccessDeniedException for this account class, got {code!r} ({message!r})"
    )
    assert message is not None and "agreement api" in message.lower(), (
        "expected the denial message to name the Agreement API surface specifically "
        f"(this account class's restriction), not a generic permissions message; got "
        f"{message!r}"
    )

    # effect absent: the denied call consumed nothing.
    offers_after = _offer_tokens(bedrock, model_id)
    assert offers_after, (
        f"expected {model_id!r} to still show an outstanding agreement offer after "
        f"the denied call, got {offers_after!r}"
    )
    availability_after = _availability_fields(bedrock, model_id)
    assert availability_after == availability_before, (
        "expected the denied call to leave agreement availability unchanged, "
        f"before={availability_before!r} after={availability_after!r}"
    )


def _error_code_and_message(fn):
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("expected CreateFoundationModelAgreement to raise, it succeeded")


def _offer_tokens(bedrock, model_id):
    try:
        offers = bedrock.list_foundation_model_agreement_offers(modelId=model_id)
    except ClientError:
        return []
    return [o.get("offerToken") for o in offers.get("offers", [])]


def _availability_fields(bedrock, model_id):
    resp = bedrock.get_foundation_model_availability(modelId=model_id)
    return {
        "agreementAvailability": resp["agreementAvailability"],
        "authorizationStatus": resp["authorizationStatus"],
        "entitlementAvailability": resp["entitlementAvailability"],
        "regionAvailability": resp["regionAvailability"],
    }


def _find_model_with_offer(bedrock):
    for model_id in _CANDIDATE_MODEL_IDS:
        try:
            offers = bedrock.list_foundation_model_agreement_offers(modelId=model_id)
        except ClientError:
            continue
        for offer in offers.get("offers", []):
            token = offer.get("offerToken")
            if token:
                return model_id, token
    return None, None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

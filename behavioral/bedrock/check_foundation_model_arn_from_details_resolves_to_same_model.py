"""foundation-model-arn-from-details-resolves-to-same-model."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "foundation-model-arn-from-details-resolves-to-same-model"
GROUP = "foundation_models"
SERVICES = ["bedrock"]

_MODEL = "amazon.nova-lite-v1:0"
_PROVIDER = "Amazon"


def _profile(details: dict) -> tuple:
    """The descriptive fields a model read carries, in a comparable form."""
    return (
        details["modelId"],
        details["modelArn"],
        details.get("modelName"),
        details.get("providerName"),
        tuple(sorted(details.get("inputModalities", []))),
        tuple(sorted(details.get("outputModalities", []))),
        tuple(sorted(details.get("inferenceTypesSupported", []))),
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFoundationModel returns modelDetails.modelArn, the Regional foundation-model ARN of the
    model; that ARN given back as modelIdentifier resolves to the same model, and the provider's
    ListFoundationModels summary of the model carries the same ARN.
    """
    bedrock = ctx.client("bedrock")

    by_id = bedrock.get_foundation_model(modelIdentifier=_MODEL)["modelDetails"]
    arn = by_id["modelArn"]
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:bedrock:{re.escape(ctx.region)}::foundation-model/{re.escape(_MODEL)}",
        arn,
    ), f"modelDetails.modelArn is {arn!r}, not the Regional foundation-model ARN of {_MODEL}"

    by_arn = bedrock.get_foundation_model(modelIdentifier=arn)["modelDetails"]
    assert _profile(by_arn) == _profile(by_id), (
        f"the model read by its ARN differs from the read by its id: "
        f"{_profile(by_arn)!r} vs {_profile(by_id)!r}"
    )

    listed = bedrock.list_foundation_models(byProvider=_PROVIDER)["modelSummaries"]
    arns = [s["modelArn"] for s in listed if s["modelId"] == _MODEL]
    assert arns == [arn], (
        f"the {_PROVIDER} model listing carries {arns!r} for {_MODEL}, expected only its modelArn"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

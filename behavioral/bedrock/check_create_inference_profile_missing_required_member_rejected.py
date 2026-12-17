"""create-inference-profile-missing-required-member-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-inference-profile-missing-required-member-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

# A public, system-defined profile id; the check copies it into a profile of its own.
_SOURCE_SUFFIX = "amazon.nova-micro-v1:0"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the create to be refused, but it was accepted: {result!r}")


def _profiles(bedrock, type_equals):
    found = []
    token = None
    while True:
        kwargs = {"typeEquals": type_equals}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_inference_profiles(**kwargs)
        found += page.get("inferenceProfileSummaries", [])
        token = page.get("nextToken")
        if not token:
            return found


def _source_arn(bedrock):
    for p in _profiles(bedrock, "SYSTEM_DEFINED"):
        if p["inferenceProfileId"].split(".", 1)[-1] == _SOURCE_SUFFIX:
            return p["inferenceProfileArn"]
    raise AssertionError(f"no system-defined inference profile routes {_SOURCE_SUFFIX!r}")


def _delete_profile(bedrock, arn):
    try:
        bedrock.delete_inference_profile(inferenceProfileIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateInferenceProfile refuses a request lacking modelSource or inferenceProfileName and
    creates nothing, while the same request carrying both creates an ACTIVE profile.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_CreateInferenceProfile.html
    """
    # Client-side validation would stop the incomplete requests before they reach the service.
    raw = ctx.client("bedrock", config=Config(parameter_validation=False))
    bedrock = ctx.client("bedrock")
    source = _source_arn(bedrock)
    name = ctx.unique_name("sim2real-iprq-")
    tag = [{"key": "sim2real", "value": CHECK}]

    def _create_and_register(**kwargs):
        made = raw.create_inference_profile(tags=tag, **kwargs)
        arn = made["inferenceProfileArn"]
        ctx.on_cleanup(lambda a=arn: _delete_profile(bedrock, a))
        return made

    no_source = _refusal(lambda: _create_and_register(inferenceProfileName=name))
    assert no_source == ("ValidationException", (
        "1 validation error detected: Value null at 'modelSource' failed to satisfy "
        "constraint: Member must not be null"
    )), (
        f"a create without modelSource gave {no_source!r}"
    )
    no_name = _refusal(lambda: _create_and_register(modelSource={"copyFrom": source}))
    assert no_name == ("ValidationException", (
        "1 validation error detected: Value null at 'inferenceProfileName' failed to satisfy "
        "constraint: Member must not be null"
    )), (
        f"a create without inferenceProfileName gave {no_name!r}"
    )
    leaked = [p for p in _profiles(bedrock, "APPLICATION") if p["inferenceProfileName"] == name]
    assert leaked == [], f"a refused create left {len(leaked)} profile(s) named {name!r}"

    made = _create_and_register(inferenceProfileName=name, modelSource={"copyFrom": source})
    assert made["status"] == "ACTIVE", f"the complete create returned status {made['status']!r}"
    got = bedrock.get_inference_profile(inferenceProfileIdentifier=made["inferenceProfileArn"])
    assert got["inferenceProfileName"] == name, (
        f"the created profile reads back named {got['inferenceProfileName']!r}"
    )
    assert got["type"] == "APPLICATION", f"the created profile has type {got['type']!r}"
    source_models = {m["modelArn"] for m in bedrock.get_inference_profile(
        inferenceProfileIdentifier=source)["models"]}
    copied = {m["modelArn"] for m in got["models"]}
    assert copied == source_models, (
        f"the copy routes {len(copied)} model(s), the source {len(source_models)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

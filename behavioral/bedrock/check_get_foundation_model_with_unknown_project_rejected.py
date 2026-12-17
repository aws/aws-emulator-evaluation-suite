"""get-foundation-model-with-unknown-project-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-foundation-model-with-unknown-project-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

_MODEL = "amazon.nova-lite-v1:0"


def _refused(call) -> tuple[str, str]:
    """(code, message) the call is refused with; an answer instead of a refusal fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read was expected to be refused, got {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFoundationModel scoped to a well-formed project id the caller never created is refused
    with ValidationException, while the same model read with the default project scope succeeds.
    """
    bedrock = ctx.client("bedrock")
    ghost = f"proj_{uuid.uuid4().hex}"

    control = bedrock.get_foundation_model(modelIdentifier=_MODEL, projectIdentifier="default")
    assert control["modelDetails"]["modelId"] == _MODEL, (
        f"the default-scoped read answered {control['modelDetails']['modelId']!r}"
    )

    got = _refused(
        lambda: bedrock.get_foundation_model(modelIdentifier=_MODEL, projectIdentifier=ghost)
    )
    assert got == ("ValidationException", "The requested project was not found."), (
        f"the read scoped to a project that does not exist gave {got!r}"
    )

    missing = _refused(lambda: bedrock.get_project(projectIdentifier=ghost))
    assert missing == ("ResourceNotFoundException", "The requested project was not found."), (
        f"GetProject on the never-created project id gave {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

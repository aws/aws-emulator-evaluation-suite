"""list-resources-of-bedrock-guardrail-version-refused-as-unsupported."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-of-bedrock-guardrail-version-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

VERSION_TYPE = "AWS::Bedrock::GuardrailVersion"
GUARDRAIL_TYPE = "AWS::Bedrock::Guardrail"


def _answer_refused(call) -> tuple:
    """(code, message, HTTP status) that ``call`` is refused with; an answer fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal, the service answered {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::Bedrock::GuardrailVersion has a read handler but no list handler: ListResources of it
    is refused as unsupported while guardrails list and GetResource of it answers not-found.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")

    # Legal neighbour: the parent type, which declares a list handler, lists in the same call shape.
    page = cc.list_resources(TypeName=GUARDRAIL_TYPE, MaxResults=5)
    assert page["TypeName"] == GUARDRAIL_TYPE, (
        f"listing {GUARDRAIL_TYPE} echoed TypeName {page.get('TypeName')!r}"
    )
    rows = page["ResourceDescriptions"]
    assert isinstance(rows, list) and len(rows) <= 5, (
        f"listing {GUARDRAIL_TYPE} with MaxResults 5 returned {len(rows)!r} rows"
    )

    refused = _answer_refused(lambda: cc.list_resources(TypeName=VERSION_TYPE))
    expected = (
        "UnsupportedActionException",
        f"Resource type {VERSION_TYPE} does not support LIST action",
        400,
    )
    assert refused == expected, f"listing {VERSION_TYPE}: expected {expected!r}, got {refused!r}"

    # A ResourceModel naming a parent does not turn the refused action into a scoped list.
    scoped = _answer_refused(lambda: cc.list_resources(
        TypeName=VERSION_TYPE, ResourceModel=json.dumps({"GuardrailIdentifier": "a1b2c3d4e5f6"})))
    assert scoped == expected, (
        f"listing {VERSION_TYPE} with a ResourceModel: expected {expected!r}, got {scoped!r}"
    )

    # The type is registered: its read handler answers for a guardrail version that does not exist.
    absent = "".join(ch for ch in ctx.unique_name("ccgv").lower() if ch.isalnum())
    identifier = f"{absent}|1"
    code, message, status = _answer_refused(
        lambda: cc.get_resource(TypeName=VERSION_TYPE, Identifier=identifier))
    assert (code, status) == ("ResourceNotFoundException", 400), (
        f"reading an absent {VERSION_TYPE} gave {(code, status)!r}: {message!r}"
    )
    # The handler's own failure text sits between the type prefix and the not-found trailer.
    head = f"{VERSION_TYPE} Handler returned status FAILED: "
    trailer = re.search(
        r" \(HandlerErrorCode: NotFound, RequestToken: "
        r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\)$", message)
    assert message.startswith(head) and trailer, (
        f"reading an absent {VERSION_TYPE} gave message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

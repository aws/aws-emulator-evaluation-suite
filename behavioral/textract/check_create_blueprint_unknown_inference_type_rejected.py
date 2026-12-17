"""create-blueprint-unknown-inference-type-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-blueprint-unknown-inference-type-rejected"
GROUP = "blueprints"
SERVICES = ["textract"]


def _schema(inference: str) -> str:
    return json.dumps({
        "class": "GymPass",
        "description": "A gym membership pass",
        "properties": {
            "MemberSince": {"type": "string", "inferenceType": inference,
                            "description": "Year the membership started"},
        },
    })


def _gone_ok(undo, *codes: str):
    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_it


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A field whose inferenceType is neither explicit nor inferred makes CreateBlueprint refuse the
    schema and create nothing; the same blueprint with inferenceType inferred is accepted.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/insights-blueprint-schemas.html
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-bpinf-")
    try:
        made = tx.create_blueprint(BlueprintName=name, Schema=_schema("estimated"),
                                   Tags={"sim2real": CHECK})
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(_gone_ok(lambda a=made["BlueprintArn"]: tx.delete_blueprint(BlueprintArn=a),
                                "ResourceNotFoundException"))
        raise AssertionError(f"an unknown inferenceType was accepted: {made['BlueprintArn']!r}")
    assert code == "ValidationException", f"the unknown inferenceType was refused with {code!r}"
    assert message == ("The provided blueprint schema is not valid. Blueprint has invalid schema\n"
                       "1 JSON schema incompatible with Textract Blueprint schema"), (
        f"the refusal message was {message!r}")

    # The refused request must not have claimed the name: the legal neighbour reuses it.
    arn = tx.create_blueprint(BlueprintName=name, Schema=_schema("inferred"),
                              Tags={"sim2real": CHECK})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    shape = (rf"^arn:aws[a-z-]*:textract:{re.escape(ctx.region)}:{ctx.account}"
             r":blueprint/[a-zA-Z0-9-]{12,36}$")
    assert re.fullmatch(shape, arn), (
        f"CreateBlueprint returned {arn!r}, not a blueprint ARN in this account and Region")
    got = tx.get_blueprint(BlueprintArn=arn)
    assert got["BlueprintName"] == name, f"the accepted blueprint is named {got['BlueprintName']!r}"
    field = json.loads(got["Schema"])["properties"]["MemberSince"]
    assert field.get("inferenceType") == "inferred", f"the stored field reads {field!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

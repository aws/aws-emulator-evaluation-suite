"""delete-blueprint-frees-name-for-new-blueprint."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-blueprint-frees-name-for-new-blueprint"
GROUP = "blueprints"
SERVICES = ["textract"]


def _schema(field: str) -> str:
    return json.dumps({
        "class": "TicketStub",
        "description": "A stub torn from an event ticket",
        "properties": {field: {"type": "string", "inferenceType": "explicit",
                               "description": f"{field} printed on the stub"}},
    })


def _gone_ok(undo, *codes: str):
    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_it


def _assert_blueprint_arn(ctx, arn: str) -> None:
    shape = (rf"^arn:aws[a-z-]*:textract:{re.escape(ctx.region)}:{ctx.account}"
             r":blueprint/[a-zA-Z0-9-]{12,36}$")
    assert re.fullmatch(shape, arn), (
        f"CreateBlueprint returned {arn!r}, not a blueprint ARN in this account and Region")


def _refusal(fn) -> tuple[str, str]:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a blueprint removes it and frees its name: a new blueprint under that name gets a new
    ARN and its own schema, while the old ARN stays not found.
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-bpdel-")
    first = tx.create_blueprint(BlueprintName=name, Schema=_schema("Row"),
                                Tags={"sim2real": CHECK})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=first: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    _assert_blueprint_arn(ctx, first)
    assert tx.get_blueprint(BlueprintArn=first)["BlueprintName"] == name

    assert tx.delete_blueprint(BlueprintArn=first)["ResponseMetadata"]["HTTPStatusCode"] == 200
    gone = ("ResourceNotFoundException", "The requested blueprint was not found.")
    after = _refusal(lambda: tx.get_blueprint(BlueprintArn=first))
    assert after == gone, f"reading the deleted blueprint gave {after!r}"
    again = _refusal(lambda: tx.delete_blueprint(BlueprintArn=first))
    assert again == gone, f"deleting the deleted blueprint a second time gave {again!r}"

    second = tx.create_blueprint(BlueprintName=name, Schema=_schema("Seat"),
                                 Tags={"sim2real": CHECK})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=second: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    _assert_blueprint_arn(ctx, second)
    assert second != first, "re-creating a deleted blueprint's name returned the deleted ARN"
    fresh = tx.get_blueprint(BlueprintArn=second)
    assert fresh["BlueprintName"] == name, f"the new blueprint is named {fresh['BlueprintName']!r}"
    fields = sorted(json.loads(fresh["Schema"])["properties"])
    assert fields == ["Seat"], f"the new blueprint carries fields {fields!r}, expected ['Seat']"
    still = _refusal(lambda: tx.get_blueprint(BlueprintArn=first))
    assert still == gone, f"the old ARN answered {still!r} after its name was reused"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

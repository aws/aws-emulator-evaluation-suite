"""get-blueprint-returns-submitted-table-schema-and-tags."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-blueprint-returns-submitted-table-schema-and-tags"
GROUP = "blueprints"
SERVICES = ["textract"]

# A header field plus a repeating table modelled through $defs and $ref.
_DOC = {
    "class": "PackingSlip",
    "description": "A packing slip listing the items in one shipment",
    "$defs": {
        "SlipLine": {
            "properties": {
                "Sku": {"type": "string", "inferenceType": "explicit", "description": "Item code"},
                "Count": {"type": "number", "inferenceType": "explicit", "description": "Units packed"},
            }
        }
    },
    "properties": {
        "OrderRef": {"type": "string", "inferenceType": "explicit",
                     "description": "Order reference at the top of the slip"},
        "Lines": {"type": "array", "description": "Items in the shipment",
                  "items": {"$ref": "#/$defs/SlipLine"}},
    },
}


def _gone_ok(undo, *codes: str):
    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_it


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBlueprint returns the name and the schema document as submitted, table definitions included,
    and the tags given at create are readable on the blueprint ARN.
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-bpget-")
    label = ctx.unique_name("slip-")
    arn = tx.create_blueprint(BlueprintName=name, Schema=json.dumps(_DOC),
                              Tags={"sim2real": CHECK, "label": label})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    prefix = f"arn:aws:textract:{ctx.region}:{ctx.account}:blueprint/"
    assert arn.startswith(prefix) and 12 <= len(arn[len(prefix):]) <= 36, (
        f"CreateBlueprint returned {arn!r}, not a blueprint ARN in this account and Region")

    got = tx.get_blueprint(BlueprintArn=arn)
    assert got["BlueprintArn"] == arn, f"GetBlueprint answered for {got['BlueprintArn']!r}"
    assert got["BlueprintName"] == name, f"stored name is {got['BlueprintName']!r}, expected {name!r}"
    stored = json.loads(got["Schema"])
    assert stored == _DOC, f"stored schema differs from the submitted one: {stored!r}"
    assert got["LastModifiedTime"] >= got["CreationTime"], (
        f"LastModifiedTime {got['LastModifiedTime']!r} precedes CreationTime {got['CreationTime']!r}")

    listed = tx.list_tags_for_resource(ResourceARN=arn)["Tags"]
    assert listed == {"sim2real": CHECK, "label": label}, f"blueprint tags read back as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

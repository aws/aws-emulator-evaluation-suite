"""create-blueprint-duplicate-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-blueprint-duplicate-name-rejected"
GROUP = "blueprints"
SERVICES = ["textract"]


def _schema(*fields: str) -> str:
    return json.dumps({
        "class": "ParkingPermit",
        "description": "A residential parking permit",
        "properties": {f: {"type": "string", "inferenceType": "explicit",
                           "description": f"{f} on the permit"} for f in fields},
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
    raise AssertionError(f"expected a refusal, the call created {got!r}")


def _named(tx, name: str) -> list[str]:
    arns, token = [], None
    for _ in range(50):
        page = tx.list_blueprints(ResourceOwner="ACCOUNT", **({"NextToken": token} if token else {}))
        arns += [b["BlueprintArn"] for b in page["Blueprints"] if b.get("BlueprintName") == name]
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError("ListBlueprints(ACCOUNT) still paging after 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateBlueprint under a name the account already holds is refused as a conflict and
    leaves the first blueprint's schema untouched; the same schema under a new name is accepted.
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-bpdup-")
    original = tx.create_blueprint(BlueprintName=name, Schema=_schema("Zone"),
                                   Tags={"sim2real": CHECK})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=original: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    _assert_blueprint_arn(ctx, original)

    code, message = _refusal(lambda: tx.create_blueprint(
        BlueprintName=name, Schema=_schema("Zone", "Plate"), Tags={"sim2real": CHECK}))
    assert code == "ConflictException", f"a duplicate name was refused with {code!r}: {message!r}"
    assert message == "A blueprint with the same name already exists.", (
        f"duplicate-name message was {message!r}")

    kept = sorted(json.loads(tx.get_blueprint(BlueprintArn=original)["Schema"])["properties"])
    assert kept == ["Zone"], f"the refused create changed the stored schema to fields {kept!r}"
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(15.0, min(90.0, left - 60.0))
    holders = _named(tx, name)
    while holders != [original] and time.monotonic() < deadline:
        time.sleep(2)
        holders = _named(tx, name)
    assert holders == [original], f"blueprints listed under the name: {holders!r}"

    other = ctx.unique_name("sim2real-behav-bpdup-")
    neighbour = tx.create_blueprint(BlueprintName=other, Schema=_schema("Zone", "Plate"),
                                    Tags={"sim2real": CHECK})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=neighbour: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    _assert_blueprint_arn(ctx, neighbour)
    assert neighbour != original, "a new name returned the existing blueprint's ARN"
    fields = sorted(json.loads(tx.get_blueprint(BlueprintArn=neighbour)["Schema"])["properties"])
    assert fields == ["Plate", "Zone"], f"the accepted blueprint stored fields {fields!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

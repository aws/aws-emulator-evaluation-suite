"""list-blueprints-includes-created-then-omits-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-blueprints-includes-created-then-omits-deleted"
GROUP = "blueprints"
SERVICES = ["textract"]

_SCHEMA = json.dumps({
    "class": "BoardingPass",
    "description": "An airline boarding pass",
    "properties": {
        "FlightNumber": {"type": "string", "inferenceType": "explicit",
                         "description": "Flight number printed on the pass"},
        "Gate": {"type": "string", "inferenceType": "explicit", "description": "Departure gate"},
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


def _summaries(tx, owner: str) -> list[dict]:
    """Every blueprint summary ListBlueprints returns for ``owner``, across all pages."""
    found, token = [], None
    for _ in range(50):
        kwargs = {"ResourceOwner": owner}
        if token:
            kwargs["NextToken"] = token
        page = tx.list_blueprints(**kwargs)
        found.extend(page["Blueprints"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"ListBlueprints({owner}) still paging after 50 pages")


def _poll(ctx, read, ok, what: str):
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(15.0, min(120.0, left - 40.0))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold before the deadline; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An account-owned blueprint appears in ListBlueprints(ACCOUNT) with its name and creation time,
    never among the service-owned public blueprints, and leaves the listing once deleted.
    """
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-behav-bplist-")
    arn = tx.create_blueprint(BlueprintName=name, Schema=_SCHEMA,
                              Tags={"sim2real": CHECK})["BlueprintArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: tx.delete_blueprint(BlueprintArn=a),
                            "ResourceNotFoundException"))
    own = (rf"^arn:aws[a-z-]*:textract:{re.escape(ctx.region)}:{ctx.account}"
           r":blueprint/[a-zA-Z0-9-]{12,36}$")
    assert re.fullmatch(own, arn), (
        f"CreateBlueprint returned {arn!r}, not a blueprint ARN in this account and Region")

    stored = tx.get_blueprint(BlueprintArn=arn)

    mine = _poll(ctx, lambda: [b for b in _summaries(tx, "ACCOUNT") if b["BlueprintArn"] == arn],
                 lambda rows: len(rows) == 1, "the new blueprint listed once under ACCOUNT")
    summary = mine[0]
    assert summary.get("BlueprintName") == name, (
        f"the listed summary names {summary.get('BlueprintName')!r}, expected {name!r}")
    assert summary["CreationTime"] == stored["CreationTime"], (
        f"listed CreationTime {summary['CreationTime']!r} differs from GetBlueprint's "
        f"{stored['CreationTime']!r}")

    public = _summaries(tx, "SERVICE")
    assert public, "ListBlueprints(SERVICE) returned no public blueprints"
    assert all(b["BlueprintArn"] != arn for b in public), (
        "the account-owned blueprint was listed among the service-owned blueprints")
    documented = (r"^arn:aws[a-z-]*:textract:[a-zA-Z0-9-]*:(aws|[0-9]{12})"
                  r":blueprint/(public-[a-zA-Z0-9-_]{1,30}|[a-zA-Z0-9-]{12,36})$")
    service_arns = {b["BlueprintArn"] for b in public}
    odd = sorted(a for a in service_arns if not re.fullmatch(documented, a)
                 or a.split(":")[4] == ctx.account)
    assert not odd, f"service-owned listing holds ARNs not owned by the service: {odd[:3]!r}"
    overlap = service_arns & {b["BlueprintArn"] for b in _summaries(tx, "ACCOUNT")}
    assert not overlap, (
        f"ListBlueprints(ACCOUNT) holds {len(overlap)} service-owned blueprint(s)")

    tx.delete_blueprint(BlueprintArn=arn)
    _poll(ctx, lambda: [b for b in _summaries(tx, "ACCOUNT") if b["BlueprintArn"] == arn],
          lambda rows: rows == [], "the deleted blueprint leaving the ACCOUNT listing")
    code, message = _refusal(lambda: tx.get_blueprint(BlueprintArn=arn))
    assert (code, message) == ("ResourceNotFoundException", "The requested blueprint was not found."), (
        f"reading the deleted blueprint gave {code!r}: {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

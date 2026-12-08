"""import-api-keys-reads-columns-by-header-name-in-any-order-and-case."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-reads-columns-by-header-name-in-any-order-and-case"
GROUP = "api-keys"
SERVICES = ["apigateway"]

# Reversed relative to the documented Name,Key order, mixed case, plus a column AWS ignores.
_HEADER = "uSaGePlAnIdS,DESCRIPTION,Colour,kEy,enabled,nAmE"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportApiKeys maps CSV columns by header name regardless of case and order: each key gets
    its own name, value, description and enabled flag, joins the named usage plan, and an
    unrecognised column is ignored.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-key-file-format.html
    """
    ag = ctx.client("apigateway")
    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("sim2real-import-cols-"), tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda p=plan_id: ag.delete_usage_plan(usagePlanId=p),
                             "NotFoundException"))

    rows = [
        {"name": ctx.unique_name("sim2real-import-off-"), "value": ctx.unique_name("sim2realvalueoff"),
         "description": "imported switched off", "enabled": "false"},
        {"name": ctx.unique_name("sim2real-import-on-"), "value": ctx.unique_name("sim2realvalueon"),
         "description": "imported switched on", "enabled": "TRUE"},
    ]
    lines = [_HEADER] + [
        f"{plan_id},{r['description']},teal,{r['value']},{r['enabled']},{r['name']}" for r in rows
    ]
    imported = ag.import_api_keys(
        body=("\n".join(lines) + "\n").encode(), format="csv", failOnWarnings=True,
    )
    ids = imported.get("ids", [])
    for key_id in ids:
        ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
    assert len(ids) == 2, f"the import answered {len(ids)} key id(s), expected 2"
    assert not imported.get("warnings"), f"the import warned: {imported.get('warnings')!r}"

    by_name = {}
    for key_id in ids:
        key = ag.get_api_key(apiKey=key_id, includeValue=True)
        by_name[key["name"]] = key
    assert sorted(by_name) == sorted(r["name"] for r in rows), (
        f"the imported keys carry {len(by_name)} name(s) that are not the two in the nAmE column"
    )
    for row in rows:
        key = by_name[row["name"]]
        assert key["value"] == row["value"], (
            f"key {row['name']!r} holds a value other than its kEy column"
        )
        assert key.get("description") == row["description"], (
            f"key {row['name']!r} has description {key.get('description')!r}, "
            f"expected {row['description']!r}"
        )
        wanted = row["enabled"].lower() == "true"
        assert key["enabled"] is wanted, (
            f"key {row['name']!r} has enabled {key['enabled']!r}, expected {wanted!r}"
        )
        assert "Colour" not in key and "teal" not in key.values(), (
            f"the ignored column surfaced on key {row['name']!r}: {sorted(key)!r}"
        )

    members = {
        k["id"]: k["name"]
        for page in ag.get_paginator("get_usage_plan_keys").paginate(usagePlanId=plan_id)
        for k in page["items"]
    }
    assert members == {by_name[r["name"]]["id"]: r["name"] for r in rows}, (
        f"the usage plan holds {len(members)} key(s), expected exactly the two imported ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

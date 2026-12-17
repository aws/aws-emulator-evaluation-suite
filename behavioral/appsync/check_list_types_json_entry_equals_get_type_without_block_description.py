"""list-types-json-entry-equals-get-type-without-block-description."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-types-json-entry-equals-get-type-without-block-description"
GROUP = "types"
SERVICES = ["appsync"]

BLURB = "A part held in stock"

SCHEMA_SDL = (
    f'"""{BLURB}"""\n'
    "type Sprocket {\n  partNo: ID!\n  teeth: Int\n}\n\n"
    "type Query {\n  sprocket(partNo: ID!): Sprocket\n}\n"
)

MEMBERS = ("arn", "definition", "description", "format", "name")


def _teardown(undo, *not_found):
    """Cleanup that runs ``undo``; only the resource's own not-found codes mean already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schema_settled(appsync, api_id, budget_s=120.0):
    """Poll schema creation until it leaves PROCESSING; return the terminal status."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status not in ("PROCESSING", "NOT_APPLICABLE"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"schema creation still {status!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _listed(appsync, api_id, fmt):
    """Every ListTypes entry in ``fmt``, across all pages, keyed by name."""
    found = {}
    for page in appsync.get_paginator("list_types").paginate(apiId=api_id, format=fmt):
        for entry in page["types"]:
            found[entry["name"]] = entry
    return found


def _listed_with(appsync, api_id, fmt, name, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        found = _listed(appsync, api_id, fmt)
        if name in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTypes ({fmt}) never listed {name}; it lists {sorted(found)!r}")
        time.sleep(2.0)


def _field_types(definition):
    """Field name -> (kind if sent, name or wrapped name) from a JSON-format type definition."""
    out = {}
    for field in definition["fields"]:
        kind = field["type"].get("kind")
        inner = field["type"].get("name") or (field["type"].get("ofType") or {}).get("name")
        out[field["name"]] = (kind, inner)
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A schema type's JSON ListTypes entry equals GetType on arn, definition, description, format
    and name; the SDL block-string description reaches neither the member nor either definition.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_ListTypes.html
    """
    appsync = ctx.client("appsync")
    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jsontypes-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA_SDL.encode())
    status = _schema_settled(appsync, api_id)
    assert status == "SUCCESS", f"the schema ended as {status!r}"

    as_json = _listed_with(appsync, api_id, "JSON", "Sprocket")
    entry = as_json["Sprocket"]
    single = appsync.get_type(apiId=api_id, typeName="Sprocket", format="JSON")["type"]
    differing = [m for m in MEMBERS if entry.get(m) != single.get(m)]
    assert differing == [], (
        f"ListTypes and GetType (JSON) disagree on {differing!r}: "
        f"list={ {m: entry.get(m) for m in differing}!r} get={ {m: single.get(m) for m in differing}!r}")

    expected_arn = f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/types/Sprocket"
    assert (single.get("name"), single.get("format"), single.get("arn")) == (
        "Sprocket", "JSON", expected_arn), (
        f"GetType (JSON) reports name/format/arn {single.get('name')!r}, "
        f"{single.get('format')!r}, {single.get('arn')!r}")
    assert "description" not in single and "description" not in entry, (
        f"a description surfaced: get={single.get('description')!r} list={entry.get('description')!r}")

    definition = json.loads(single["definition"])
    assert (definition.get("name"), definition.get("kind")) == ("Sprocket", "OBJECT"), (
        f"the JSON definition describes {definition.get('name')!r} as {definition.get('kind')!r}")
    assert _field_types(definition) == {"partNo": ("NON_NULL", "ID"), "teeth": (None, "Int")}, (
        f"the JSON definition's fields are {_field_types(definition)!r}")
    assert BLURB not in single["definition"], "the JSON definition carries the block description"

    as_sdl = appsync.get_type(apiId=api_id, typeName="Sprocket", format="SDL")["type"]
    assert (as_sdl.get("arn"), as_sdl.get("format"), "description" in as_sdl) == (
        expected_arn, "SDL", False), (
        f"the SDL view reports arn/format/description {as_sdl.get('arn')!r}, "
        f"{as_sdl.get('format')!r}, {as_sdl.get('description')!r}")
    assert BLURB not in as_sdl["definition"], (
        f"the SDL definition carries the block description: {as_sdl['definition']!r}")
    assert "Query" in as_json, f"ListTypes (JSON) omits Query; it lists {sorted(as_json)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

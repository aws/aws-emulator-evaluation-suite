"""schema-version-latest-matches-highest-listed-version."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "schema-version-latest-matches-highest-listed-version"
GROUP = "versioning"
SERVICES = ["iot-managed-integrations"]


def _version_key(text):
    """Order dotted versions part by part, numbers numerically and any other part after them."""
    return tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in text.split("."))


def _list_all(ctx, mi, **filters):
    """Every definition schema version matching the filters, following continuation tokens."""
    found, token = [], None
    while (ctx.time_left() or 300.0) > 30:
        kwargs = {"Type": "definition", **filters}
        if token:
            kwargs["NextToken"] = token
        page = mi.list_schema_versions(**kwargs)
        found.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"listing definition schema versions with {filters!r} did not finish within the budget")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A definition schema that lists several versions reads at $latest as the highest of them,
    with the same document as reading that version explicitly.
    """
    # The service has endpoints only in a few Regions; this one serves the public AWS schemas.
    mi = ctx.client("iot-managed-integrations", region="eu-west-1")

    by_schema = {}
    for item in _list_all(ctx, mi, Namespace="aws"):
        by_schema.setdefault(item["SchemaId"], set()).add(item["SemanticVersion"])
    multi = sorted(sid for sid, found in by_schema.items() if len(found) > 1)
    assert multi, f"no aws definition schema listed more than one version: {sorted(by_schema)!r}"
    schema_id = multi[0]

    listed = _list_all(ctx, mi, SchemaId=schema_id)
    other_ids = sorted({item["SchemaId"] for item in listed} - {schema_id})
    assert not other_ids, f"filtering by {schema_id!r} also listed {other_ids!r}"
    versions = {item["SemanticVersion"] for item in listed}
    assert versions == by_schema[schema_id], (
        f"filtering by {schema_id!r} listed {sorted(versions)!r}, "
        f"the namespace listing named {sorted(by_schema[schema_id])!r}"
    )
    ordered = sorted(versions, key=_version_key)
    highest = ordered[-1]

    latest = mi.get_schema_version(Type="definition", SchemaVersionedId=f"{schema_id}@$latest")
    got = (latest.get("SchemaId"), latest.get("Type"), latest.get("Namespace"), latest.get("SemanticVersion"))
    assert got == (schema_id, "definition", "aws", highest), (
        f"$latest of {schema_id!r} read as {got!r}; listed versions {ordered!r}"
    )

    explicit = mi.get_schema_version(Type="definition", SchemaVersionedId=f"{schema_id}@{highest}")
    assert explicit.get("SemanticVersion") == highest, (
        f"reading {schema_id}@{highest} returned version {explicit.get('SemanticVersion')!r}"
    )
    assert explicit.get("Schema") == latest.get("Schema"), (
        f"{schema_id}@{highest} and {schema_id}@$latest returned different schema documents"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""schema-version-list-filters-scope-items."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "schema-version-list-filters-scope-items"
GROUP = "query"
SERVICES = ["iot-managed-integrations"]


def _entries(ctx, mi, **filters):
    """(SchemaId, SemanticVersion, Namespace) of every capability version the filters list, across pages."""
    found, token = set(), None
    while (ctx.time_left() or 300.0) > 30:
        kwargs = {"Type": "capability", **filters}
        if token:
            kwargs["NextToken"] = token
        page = mi.list_schema_versions(**kwargs)
        found.update((i["SchemaId"], i["SemanticVersion"], i.get("Namespace")) for i in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"listing capability schema versions with {filters!r} did not finish within the budget")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A namespace or semantic version filter on schema versions lists exactly the entries of the
    unfiltered listing that match it, and a schema id plus version names that one entry.
    """
    # The service has endpoints only in a few Regions; this one serves the public AWS schemas.
    mi = ctx.client("iot-managed-integrations", region="eu-west-1")

    first = mi.list_schema_versions(Type="capability", Namespace="aws", MaxResults=1).get("Items", [])
    assert first, f"the aws capability namespace listed no schema versions: {first!r}"
    seed = first[0]
    schema_id, version = seed["SchemaId"], seed["SemanticVersion"]

    everything = _entries(ctx, mi)
    in_namespace = {e for e in everything if e[2] == "aws"}
    other_namespaces = everything - in_namespace
    assert other_namespaces, f"the unfiltered listing held only aws schemas: {sorted(everything)!r}"
    by_namespace = _entries(ctx, mi, Namespace="aws")
    assert by_namespace == in_namespace, (
        f"Namespace=aws listed {sorted(by_namespace)!r}; the unfiltered listing's aws entries are "
        f"{sorted(in_namespace)!r}"
    )

    at_version = {e for e in everything if e[1] == version}
    assert everything - at_version, f"every listed capability version is {version!r}"
    by_version = _entries(ctx, mi, SemanticVersion=version)
    assert by_version == at_version, (
        f"SemanticVersion={version!r} listed {len(by_version)} entries, other versions "
        f"{sorted({e[1] for e in by_version} - {version})!r}, missing {sorted(at_version - by_version)!r}"
    )

    exact = mi.list_schema_versions(
        Type="capability", SchemaId=schema_id, SemanticVersion=version
    ).get("Items", [])
    assert exact == [seed], f"{schema_id}@{version} listed as {exact!r}, expected only {seed!r}"

    read = mi.get_schema_version(Type="capability", SchemaVersionedId=f"{schema_id}@{version}")
    pair = {k: read.get(k) for k in ("SchemaId", "Namespace", "SemanticVersion", "Visibility", "Description")}
    listed = {k: seed.get(k) for k in pair}
    assert pair == listed, f"GetSchemaVersion returned {pair!r} for an entry listed as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

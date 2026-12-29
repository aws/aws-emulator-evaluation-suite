"""schema-version-unlisted-version-not-found."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schema-version-unlisted-version-not-found"
GROUP = "error-semantics"
SERVICES = ["iot-managed-integrations"]


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reading a listed capability schema at a version its listing does not name is refused as not
    found, while the same schema at a listed version reads back that version.
    """
    # The service has endpoints only in a few Regions; this one serves the public AWS schemas.
    mi = ctx.client("iot-managed-integrations", region="eu-west-1")

    items = mi.list_schema_versions(Type="capability", Namespace="aws", MaxResults=5).get("Items", [])
    assert items, f"the aws capability namespace listed no schema versions: {items!r}"
    schema_id = items[0]["SchemaId"]

    versions = set()
    token = None
    while (ctx.time_left() or 300.0) > 30:
        kwargs = {"Type": "capability", "SchemaId": schema_id}
        if token:
            kwargs["NextToken"] = token
        page = mi.list_schema_versions(**kwargs)
        versions.update(item["SemanticVersion"] for item in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            break
    assert versions and not token, f"the versions of {schema_id!r} were not fully listed: {versions!r}"

    listed = sorted(versions)[0]
    control = mi.get_schema_version(Type="capability", SchemaVersionedId=f"{schema_id}@{listed}")
    assert (control.get("SchemaId"), control.get("SemanticVersion")) == (schema_id, listed), (
        f"reading listed version {schema_id}@{listed} returned "
        f"{(control.get('SchemaId'), control.get('SemanticVersion'))!r}"
    )

    unlisted = f"{max(int(v.split('.')[0]) for v in versions) + 1}.0"
    assert unlisted not in versions, f"{unlisted!r} is already listed for {schema_id!r}"
    got = _refusal(
        lambda: mi.get_schema_version(Type="capability", SchemaVersionedId=f"{schema_id}@{unlisted}")
    )
    assert got == ("ResourceNotFoundException", "Request schema not available."), (
        f"reading unlisted version {schema_id}@{unlisted} was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

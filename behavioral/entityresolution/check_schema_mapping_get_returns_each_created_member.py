"""schema-mapping-get-returns-each-created-member."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schema-mapping-get-returns-each-created-member"
GROUP = "control-plane"
SERVICES = ["entityresolution"]

_DESCRIPTION = "customer records keyed by email, with first and last name grouped"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fields_by_name(fields):
    """Index mapped input fields by fieldName, failing on a repeated name."""
    index = {}
    for field in fields:
        name = field["fieldName"]
        assert name not in index, f"fieldName {name!r} appears twice in {fields!r}"
        index[name] = field
    return index


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetSchemaMapping returns the name, ARN, description and every member of each mapped
    input field that CreateSchemaMapping set, and ListTagsForResource reads the tags it set.
    """
    er = ctx.client("entityresolution")
    name = ctx.unique_name("sim2real-er-members-")
    fields = [
        {"fieldName": "customer_id", "type": "UNIQUE_ID"},
        {"fieldName": "first", "type": "NAME_FIRST", "groupName": "full_name", "matchKey": "person"},
        {"fieldName": "last", "type": "NAME_LAST", "groupName": "full_name", "matchKey": "person"},
        {"fieldName": "mail", "type": "EMAIL_ADDRESS", "matchKey": "contact", "hashed": False},
        {"fieldName": "loyalty tier", "type": "STRING"},
    ]
    tag_map = {"sim2real": CHECK, "team": "data-quality"}

    created = er.create_schema_mapping(
        schemaName=name, description=_DESCRIPTION, mappedInputFields=fields, tags=tag_map
    )
    ctx.on_cleanup(
        _teardown(lambda: er.delete_schema_mapping(schemaName=name), "ResourceNotFoundException")
    )
    expected_arn = f"arn:aws:entityresolution:{ctx.region}:{ctx.account}:schemamapping/{name}"
    assert created["schemaArn"] == expected_arn, (
        f"CreateSchemaMapping returned schemaArn {created['schemaArn']!r}, expected {expected_arn!r}"
    )

    got = er.get_schema_mapping(schemaName=name)
    assert got["schemaName"] == name, f"schemaName read back as {got['schemaName']!r}, expected {name!r}"
    assert got["schemaArn"] == expected_arn, (
        f"GetSchemaMapping returned schemaArn {got['schemaArn']!r}, expected {expected_arn!r}"
    )
    assert got.get("description") == _DESCRIPTION, (
        f"description read back as {got.get('description')!r}, expected {_DESCRIPTION!r}"
    )

    read_fields = _fields_by_name(got["mappedInputFields"])
    assert set(read_fields) == {f["fieldName"] for f in fields}, (
        f"mapped field names read back as {sorted(read_fields)!r}, "
        f"expected {sorted(f['fieldName'] for f in fields)!r}"
    )
    for sent in fields:
        read = read_fields[sent["fieldName"]]
        for member, value in sent.items():
            assert read.get(member) == value, (
                f"field {sent['fieldName']!r} member {member!r} read back as "
                f"{read.get(member)!r}, expected {value!r}"
            )
        for member in ("groupName", "matchKey"):
            if member not in sent:
                assert member not in read, (
                    f"field {sent['fieldName']!r} gained {member}={read[member]!r} it was never given"
                )

    listed_tags = er.list_tags_for_resource(resourceArn=expected_arn)["tags"]
    assert listed_tags == tag_map, (
        f"ListTagsForResource read tags {listed_tags!r}, expected {tag_map!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

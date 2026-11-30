"""create-document-describe-returns-each-member-the-create-set."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-document-describe-returns-each-member-the-create-set"
GROUP = "documents"
SERVICES = ["ssm"]

_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "properties": {"retries": {"type": "integer", "minimum": 0}},
    "required": ["retries"],
    "additionalProperties": False,
}


def _drop(undo, *gone_codes: str):
    """Cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _until_active(ssm, name: str, budget_s: float = 90.0) -> dict:
    """DescribeDocument polled until the document leaves Creating; raises if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        doc = ssm.describe_document(Name=name)["Document"]
        if doc["Status"] in ("Active", "Failed"):
            assert doc["Status"] == "Active", (
                f"document reached {doc['Status']!r}: {doc.get('StatusInformation')!r}"
            )
            return doc
        if time.monotonic() > deadline:
            raise AssertionError(f"document still {doc['Status']!r} after {budget_s}s")
        time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """DescribeDocument returns every member CreateDocument set (display and version name, format,
    type, target type, requires, tags) and a Sha256 hash computed over the submitted content.
    """
    ssm = ctx.client("ssm")
    schema_name = ctx.unique_name("sim2real-cfgschema-")
    config_name = ctx.unique_name("sim2real-cfgdoc-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "blue"}]

    ssm.create_document(
        Name=schema_name,
        Content=json.dumps(_SCHEMA),
        DocumentType="ApplicationConfigurationSchema",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _drop(lambda: ssm.delete_document(Name=schema_name, Force=True), "InvalidDocument")
    )
    _until_active(ssm, schema_name)

    content = "retries: 3\n"
    requires = [{"Name": schema_name, "Version": "1"}]
    created = ssm.create_document(
        Name=config_name,
        Content=content,
        DocumentType="ApplicationConfiguration",
        DocumentFormat="YAML",
        DisplayName="Retry settings for blue tier",
        VersionName="release-1.0",
        TargetType="/",
        Requires=requires,
        Tags=tag_list,
    )["DocumentDescription"]
    ctx.on_cleanup(
        _drop(lambda: ssm.delete_document(Name=config_name, Force=True), "InvalidDocument")
    )
    assert created["Name"] == config_name, f"create answered Name {created['Name']!r}"

    described = _until_active(ssm, config_name)
    wanted = {
        "Name": config_name,
        "DocumentType": "ApplicationConfiguration",
        "DocumentFormat": "YAML",
        "DisplayName": "Retry settings for blue tier",
        "VersionName": "release-1.0",
        "TargetType": "/",
        "DocumentVersion": "1",
    }
    got = {key: described.get(key) for key in wanted}
    assert got == wanted, f"DescribeDocument members {got!r}, expected {wanted!r}"

    got_requires = [
        {k: r.get(k) for k in ("Name", "Version")} for r in described.get("Requires") or []
    ]
    assert got_requires == requires, f"Requires read back as {got_requires!r}, sent {requires!r}"

    got_tags = sorted((t["Key"], t["Value"]) for t in described.get("Tags") or [])
    assert got_tags == sorted((t["Key"], t["Value"]) for t in tag_list), (
        f"Tags read back as {got_tags!r}"
    )

    digest = hashlib.sha256(content.encode()).hexdigest()
    assert (described.get("HashType"), described.get("Hash")) == ("Sha256", digest), (
        f"hash read back as {described.get('HashType')!r} {described.get('Hash')!r}, "
        f"expected Sha256 of the submitted content {digest!r}"
    )

    by_version_name = ssm.describe_document(Name=config_name, VersionName="release-1.0")[
        "Document"
    ]
    assert by_version_name.get("DocumentVersion") == "1", (
        f"VersionName lookup resolved to version {by_version_name.get('DocumentVersion')!r}"
    )

    as_yaml = ssm.get_document(Name=config_name, DocumentFormat="YAML")
    assert (as_yaml.get("Content"), as_yaml.get("DocumentFormat")) == (content, "YAML"), (
        f"GetDocument in YAML returned {as_yaml.get('DocumentFormat')!r} content "
        f"{as_yaml.get('Content')!r}, expected the submitted YAML"
    )

    # GetDocument without a format answers JSON, converted from the stored YAML.
    as_json = ssm.get_document(Name=config_name)
    assert as_json.get("DocumentFormat") == "JSON", (
        f"GetDocument with no format answered {as_json.get('DocumentFormat')!r}, expected 'JSON'"
    )
    assert json.loads(as_json["Content"]) == {"retries": 3}, (
        f"JSON rendering of the YAML document was {as_json['Content']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

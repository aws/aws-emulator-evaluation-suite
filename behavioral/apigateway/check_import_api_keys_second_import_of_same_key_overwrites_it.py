"""import-api-keys-second-import-of-same-key-overwrites-it."""
from __future__ import annotations

import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "import-api-keys-second-import-of-same-key-overwrites-it"
GROUP = "api-keys"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _import(ctx, apigw, csv_text: str) -> list:
    """Import one CSV payload, register each resulting key's delete and tag it; return the ids."""
    ids = apigw.import_api_keys(body=csv_text.encode(), format="csv", failOnWarnings=True)["ids"]
    for key_id in ids:
        ctx.on_cleanup(
            _teardown(lambda k=key_id: apigw.delete_api_key(apiKey=k), "NotFoundException")
        )
        apigw.tag_resource(
            resourceArn=f"arn:aws:apigateway:{ctx.region}::/apikeys/{key_id}",
            tags={"sim2real": "api-key-reimport"},
        )
    return ids


def _keys_holding(apigw, prefix: str, value: str) -> list:
    """Every API key under ``prefix`` whose value is ``value``, across all pages."""
    pages = apigw.get_paginator("get_api_keys").paginate(nameQuery=prefix, includeValues=True)
    return [k for page in pages for k in page["items"] if k.get("value") == value]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Importing a key value a second time updates the existing API key in place: one key keeps
    that value and carries the latest import's name, description and enabled flag.
    """
    apigw = ctx.client("apigateway")
    prefix = ctx.unique_name("sim2real-reimport-")
    value = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    first_name, second_name = f"{prefix}-one", f"{prefix}-two"

    first = _import(ctx, apigw, f"Name,Key,Description,Enabled\n{first_name},{value},initial,TRUE\n")
    assert len(first) == 1, f"the first import produced {len(first)} keys"
    before = apigw.get_api_key(apiKey=first[0], includeValue=True)
    assert (before["name"], before["description"], before["enabled"]) == (
        first_name, "initial", True,
    ), f"the first import stored {before['name']!r}, {before['description']!r}, {before['enabled']!r}"

    second = _import(
        ctx, apigw, f"Name,Key,Description,Enabled\n{second_name},{value},replacement,FALSE\n"
    )
    assert second == first, (
        f"re-importing the same key value returned {len(second)} id(s), "
        f"same as the first: {second == first!r}"
    )

    after = apigw.get_api_key(apiKey=first[0], includeValue=True)
    assert (after["name"], after["description"], after["enabled"], after["value"] == value) == (
        second_name, "replacement", False, True,
    ), (
        f"after the re-import the key reads {after['name']!r}, {after['description']!r}, "
        f"enabled={after['enabled']!r}, value kept={after['value'] == value!r}"
    )

    holders = _keys_holding(apigw, prefix, value)
    assert [k["id"] for k in holders] == first, (
        f"{len(holders)} key(s) under the prefix hold the imported value; expected only the one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

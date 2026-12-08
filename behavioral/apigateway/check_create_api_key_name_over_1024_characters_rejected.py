"""create-api-key-name-over-1024-characters-rejected."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-api-key-name-over-1024-characters-rejected"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_LIMIT = 1024


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _names_with_prefix(apigw, prefix: str) -> dict:
    """{name: id} of every API key whose name starts with ``prefix``, across all pages."""
    found = {}
    for page in apigw.get_paginator("get_api_keys").paginate(nameQuery=prefix):
        for key in page["items"]:
            if key.get("name", "").startswith(prefix):
                found[key["name"]] = key["id"]
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApiKey accepts a name of exactly 1024 characters and refuses one of 1025 with a
    BadRequestException, creating no key for the refused name.
    """
    apigw = ctx.client("apigateway")
    prefix = ctx.unique_name("sim2real-keyname-")
    at_limit = prefix + "a" * (_LIMIT - len(prefix))
    over_limit = prefix + "b" * (_LIMIT + 1 - len(prefix))

    made = apigw.create_api_key(name=at_limit, tags={"sim2real": "api-key-name-bound"})
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=made["id"]), "NotFoundException"))
    stored = apigw.get_api_key(apiKey=made["id"])
    assert stored["name"] == at_limit, (
        f"a {_LIMIT}-character name read back as {len(stored['name'])} characters"
    )

    try:
        extra = apigw.create_api_key(name=over_limit, tags={"sim2real": "api-key-name-bound"})
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(
            _teardown(lambda: apigw.delete_api_key(apiKey=extra["id"]), "NotFoundException")
        )
        raise AssertionError(f"a {_LIMIT + 1}-character name was accepted and created a key")
    assert got == ("BadRequestException", "Invalid API Key name, can be at most 1024 characters."), (
        f"a {_LIMIT + 1}-character name was refused with {got!r}"
    )

    listed = _names_with_prefix(apigw, prefix)
    assert sorted(len(n) for n in listed) == [_LIMIT], (
        f"keys under the check's prefix have name lengths {sorted(len(n) for n in listed)!r}"
    )
    assert listed.get(at_limit) == made["id"], "the accepted key is missing from GetApiKeys"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

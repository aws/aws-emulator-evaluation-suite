"""put-rest-api-definition-past-six-mib-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rest-api-definition-past-six-mib-rejected"
GROUP = "import-limits"
SERVICES = ["apigateway"]

SIX_MIB = 6 * 1024 * 1024
TOO_LARGE = "Body length exceeds maximum import size."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the oversized definition was accepted: {outcome!r}")


def _swallow_missing(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _openapi(title: str, path: str, total_bytes: int) -> bytes:
    """An OpenAPI 3 document with one MOCK GET at ``path``, space-padded to ``total_bytes``."""
    doc = {
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1"},
        "paths": {
            path: {
                "get": {
                    "responses": {"200": {"description": "ok"}},
                    "x-amazon-apigateway-integration": {
                        "type": "mock",
                        "requestTemplates": {"application/json": '{"statusCode": 200}'},
                        "responses": {"default": {"statusCode": "200"}},
                    },
                }
            }
        },
    }
    text = json.dumps(doc, separators=(",", ":"))
    assert len(text) < total_bytes, f"document of {len(text)} bytes does not fit {total_bytes}"
    return (text + " " * (total_bytes - len(text))).encode("ascii")


def _paths(ag, api_id: str) -> set:
    pages = ag.get_paginator("get_resources").paginate(restApiId=api_id)
    return {item["path"] for page in pages for item in page["items"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRestApi takes a definition of exactly 6 MiB and refuses one a byte longer,
    leaving the API's name and resource tree exactly as the last accepted put left them.
    """
    ag = ctx.client("apigateway")
    api_name = ctx.unique_name("sim2real-putdef-")
    created = ag.create_rest_api(
        name=api_name,
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(_swallow_missing(lambda: ag.delete_rest_api(restApiId=api_id)))

    first_title = f"{api_name}-first"
    ag.put_rest_api(
        restApiId=api_id, mode="overwrite", body=_openapi(first_title, "/accepted", SIX_MIB)
    )
    after_first = ag.get_rest_api(restApiId=api_id)
    assert after_first["name"] == first_title, (
        f"a 6 MiB overwrite should rename the API to {first_title!r}; it is {after_first['name']!r}"
    )
    tree = _paths(ag, api_id)
    assert tree == {"/", "/accepted"}, f"resource tree after the 6 MiB put was {sorted(tree)!r}"

    refused_title = f"{api_name}-refused"
    got = _refusal(
        lambda: ag.put_rest_api(
            restApiId=api_id,
            mode="overwrite",
            body=_openapi(refused_title, "/refused", SIX_MIB + 1),
        )
    )
    assert got == ("BadRequestException", TOO_LARGE), (
        f"a definition one byte past 6 MiB answered {got!r}, expected "
        f"('BadRequestException', {TOO_LARGE!r})"
    )

    after_refusal = ag.get_rest_api(restApiId=api_id)
    assert after_refusal["name"] == first_title, (
        f"the refused put still renamed the API to {after_refusal['name']!r}"
    )
    tree = _paths(ag, api_id)
    assert tree == {"/", "/accepted"}, f"the refused put changed the resource tree to {sorted(tree)!r}"

    # The same document trimmed back to the limit goes through.
    ag.put_rest_api(
        restApiId=api_id, mode="overwrite", body=_openapi(refused_title, "/refused", SIX_MIB)
    )
    restored = ag.get_rest_api(restApiId=api_id)
    assert restored["name"] == refused_title, (
        f"the same document at 6 MiB should rename the API to {refused_title!r}; "
        f"it is {restored['name']!r}"
    )
    tree = _paths(ag, api_id)
    assert tree == {"/", "/refused"}, f"resource tree after the trimmed put was {sorted(tree)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""update-documentation-part-with-non-json-properties-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-documentation-part-with-non-json-properties-rejected"
GROUP = "documentation"
SERVICES = ["apigateway"]

_ORIGINAL = {"description": "The storefront API"}
_REVISED = {"description": "The storefront API, revised", "info": {"version": "2"}}
_NOT_JSON = "description: plain words"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an acceptance fails with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A /properties value that is not JSON is refused and leaves the part as it was, while the
    same replace with a JSON map answers 200 with the updated part, which a later read returns.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-documenting-api-quick-start-with-restapi.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-docpart-json-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    part = ag.create_documentation_part(
        restApiId=api_id, location={"type": "API"}, properties=json.dumps(_ORIGINAL),
    )
    part_id = part["id"]
    ctx.on_cleanup(_teardown(
        lambda p=part_id: ag.delete_documentation_part(restApiId=api_id, documentationPartId=p),
        "NotFoundException",
    ))

    def replace(value: str):
        return ag.update_documentation_part(
            restApiId=api_id, documentationPartId=part_id,
            patchOperations=[{"op": "replace", "path": "/properties", "value": value}],
        )

    got = _refusal(lambda: replace(_NOT_JSON))
    assert got == ("BadRequestException", "Documentation part properties must be a valid JSON."), (
        f"a non-JSON properties value drew {got!r}"
    )
    kept = ag.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    assert json.loads(kept["properties"]) == _ORIGINAL, (
        f"the refused update still changed properties to {kept['properties']!r}"
    )

    updated = replace(json.dumps(_REVISED))
    status = updated["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"the JSON replace answered HTTP {status}, expected 200"
    assert updated["id"] == part_id, "the update answered a part with a different id"
    assert updated["location"]["type"] == "API", f"the update answered {updated['location']!r}"
    assert json.loads(updated["properties"]) == _REVISED, (
        f"the update answered properties {updated['properties']!r}, expected {_REVISED!r}"
    )
    stored = ag.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    assert json.loads(stored["properties"]) == _REVISED, (
        f"a read after the update returned {stored['properties']!r}, expected {_REVISED!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""export-api-specification-other-than-oas30-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-api-specification-other-than-oas30-rejected"
GROUP = "export"
SERVICES = ["apigatewayv2"]

_LABEL = {"sim2real": "export-spec"}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the export was expected to be refused but returned {answered!r}")


def _gone(fn, code):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ExportApi serves an OpenAPI 3.0 document of the API's routes for Specification OAS30 and
    refuses any other specification, so a client cannot ask for a format the service lacks.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-export.html
    """
    gw = ctx.client("apigatewayv2")
    api_id = gw.create_api(
        Name=ctx.unique_name("sim2real-exspec-"), ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True, Tags=_LABEL,
    )["ApiId"]
    ctx.on_cleanup(_gone(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))
    gw.create_route(ApiId=api_id, RouteKey="GET /inventory/{sku}")

    doc = json.loads(gw.export_api(ApiId=api_id, Specification="OAS30",
                                   OutputType="JSON")["body"].read())
    assert str(doc.get("openapi", "")).startswith("3.0"), (
        f"an OAS30 export must declare an openapi 3.0.x version, got {doc.get('openapi')!r}"
    )
    paths = doc.get("paths") or {}
    assert set(paths) == {"/inventory/{sku}"}, (
        f"the OAS30 export must list exactly the created route's path, got {sorted(paths)!r}"
    )
    assert set(paths["/inventory/{sku}"]) >= {"get"}, (
        f"the exported path must carry the route's GET method, got {sorted(paths['/inventory/{sku}'])!r}"
    )

    got = _refusal(lambda: gw.export_api(ApiId=api_id, Specification="OAS20", OutputType="JSON"))
    assert got == (
        "BadRequestException",
        "Invalid export type detected. Currently, the only specification version is OAS30",
    ), (
        f"Specification OAS20 must be refused, got {got!r}"
    )

    again = json.loads(gw.export_api(ApiId=api_id, Specification="OAS30",
                                     OutputType="JSON")["body"].read())
    assert set(again.get("paths") or {}) == {"/inventory/{sku}"}, (
        f"after the refusal an OAS30 export must still list the route, got {again.get('paths')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

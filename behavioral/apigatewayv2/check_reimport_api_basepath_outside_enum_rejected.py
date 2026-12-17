"""reimport-api-basepath-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reimport-api-basepath-outside-enum-rejected"
GROUP = "import"
SERVICES = ["apigatewayv2"]


def _definition(title, *paths):
    return json.dumps({
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1"},
        "x-amazon-apigateway-disable-default-endpoint": True,
        "paths": {p: {"get": {"responses": {"200": {"description": "ok"}}}} for p in paths},
    })


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the reimport was expected to be refused but returned {answered!r}")


def _gone(fn, code):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _route_keys(gw, api_id):
    keys, token = set(), None
    while True:
        page = gw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys |= {r["RouteKey"] for r in page.get("Items", [])}
        token = page.get("NextToken")
        if not token:
            return keys


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReimportApi takes Basepath ignore, prepend or split only: an out-of-enum value is refused and
    leaves the routes of the last import, while Basepath ignore replaces them.
    """
    gw = ctx.client("apigatewayv2")
    title = ctx.unique_name("sim2real-rebase-")
    api_id = gw.import_api(Body=_definition(title, "/first"))["ApiId"]
    ctx.on_cleanup(_gone(lambda i=api_id: gw.delete_api(ApiId=i), "NotFoundException"))
    gw.tag_resource(ResourceArn=f"arn:aws:apigateway:{ctx.region}::/apis/{api_id}",
                    Tags={"sim2real": "reimport-basepath"})
    assert _route_keys(gw, api_id) == {"GET /first"}, (
        f"the import must create its one route, got {sorted(_route_keys(gw, api_id))!r}"
    )

    gw.reimport_api(ApiId=api_id, Basepath="ignore", Body=_definition(title, "/second"))
    keys = _route_keys(gw, api_id)
    assert keys == {"GET /second"}, (
        f"a reimport with Basepath ignore must replace the routes, got {sorted(keys)!r}"
    )

    got = _refusal(lambda: gw.reimport_api(ApiId=api_id, Basepath="merge",
                                           Body=_definition(title, "/third")))
    assert got == ("BadRequestException", "Unrecognized base path option: merge"), (
        f"Basepath merge must be refused, got {got!r}"
    )
    keys = _route_keys(gw, api_id)
    assert keys == {"GET /second"}, (
        f"the refused reimport must leave the previous routes, got {sorted(keys)!r}"
    )

    gw.reimport_api(ApiId=api_id, Basepath="ignore", Body=_definition(title, "/third"))
    keys = _route_keys(gw, api_id)
    assert keys == {"GET /third"}, (
        f"the same body with Basepath ignore must be accepted, got {sorted(keys)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

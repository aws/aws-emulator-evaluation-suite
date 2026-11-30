"""request-template-twice-the-300-kib-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-twice-the-300-kib-limit-rejected"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

KIB = 1024
TOO_LARGE = (
    "The resource being saved is too large. Consider reducing the number of modeled parameters, "
    "the number of response mappings, or perhaps the size of your VTL templates if used."
)


def _routing_template(total: int) -> str:
    """A VTL request template of ``total`` characters whose status choice follows the padding."""
    branch = (
        "\n#if($input.params('route') == 'found')"
        '{"statusCode": 200}'
        "#else"
        '{"statusCode": 404}'
        "#end"
    )
    lead = "## "
    return lead + "v" * (total - len(lead) - len(branch)) + branch


def _refused(fn):
    """(code, message) of the refusal; an accepted call fails the check with what it stored."""
    try:
        saved = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    size = len(saved.get("requestTemplates", {}).get("application/json", ""))
    raise AssertionError(f"the oversized template was accepted and stored at {size} characters")


def _delete_api(ag, api_id: str):
    def undo() -> None:
        try:
            ag.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _route(ag, api_id: str, resource_id: str, route: str):
    answer = ag.test_invoke_method(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        pathWithQueryString=f"/lookup?route={route}",
        headers={"Content-Type": "application/json"},
    )
    return answer["status"], answer.get("body")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A 64 KiB MOCK request template is saved and evaluated to its last line, while one of
    600 KiB, twice the 300 KB limit, is refused and leaves the saved template routing as before.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-bigvtl-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_delete_api(ag, api_id))
    root_id = next(
        r["id"]
        for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
        for r in page["items"]
        if r["path"] == "/"
    )
    lookup_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="lookup")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=lookup_id, httpMethod="GET", authorizationType="NONE"
    )

    within = _routing_template(64 * KIB)
    ag.put_integration(
        restApiId=api_id,
        resourceId=lookup_id,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": within},
    )
    for status, pattern, payload in (
        ("200", None, '{"outcome": "found"}'),
        ("404", "404", '{"outcome": "missing"}'),
    ):
        ag.put_method_response(
            restApiId=api_id, resourceId=lookup_id, httpMethod="GET", statusCode=status
        )
        selection = {"selectionPattern": pattern} if pattern else {}
        ag.put_integration_response(
            restApiId=api_id,
            resourceId=lookup_id,
            httpMethod="GET",
            statusCode=status,
            responseTemplates={"application/json": payload},
            **selection,
        )

    kept = ag.get_integration(restApiId=api_id, resourceId=lookup_id, httpMethod="GET")
    kept = kept["requestTemplates"]["application/json"]
    assert kept == within, f"the 64 KiB template came back as {len(kept)} characters"
    found = _route(ag, api_id, lookup_id, "found")
    assert found == (200, '{"outcome": "found"}'), (
        f"route=found through the 64 KiB template gave {found!r}"
    )
    away = _route(ag, api_id, lookup_id, "away")
    assert away == (404, '{"outcome": "missing"}'), (
        f"route=away through the 64 KiB template gave {away!r}"
    )

    got = _refused(
        lambda: ag.put_integration(
            restApiId=api_id,
            resourceId=lookup_id,
            httpMethod="GET",
            type="MOCK",
            requestTemplates={"application/json": _routing_template(600 * KIB)},
        )
    )
    assert got == ("BadRequestException", TOO_LARGE), (
        f"a 600 KiB request template answered {got!r}, expected ('BadRequestException', "
        f"{TOO_LARGE!r})"
    )

    after = ag.get_integration(restApiId=api_id, resourceId=lookup_id, httpMethod="GET")
    after = after["requestTemplates"]["application/json"]
    assert after == within, (
        f"the refused put replaced the stored template (now {len(after)} characters)"
    )
    routed = _route(ag, api_id, lookup_id, "found")
    assert routed == (200, '{"outcome": "found"}'), (
        f"after the refusal, route=found gave {routed!r}, expected 200 and the found payload"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

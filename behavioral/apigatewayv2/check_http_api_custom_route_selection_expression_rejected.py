"""http-api-custom-route-selection-expression-rejected."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-custom-route-selection-expression-rejected"
GROUP = "validation"
SERVICES = ["apigatewayv2"]

_ONLY_FORM = "${request.method} ${request.path}"
_REFUSAL = f'Route selection expression is currently limited to "{_ONLY_FORM}"'
_MARK = {"sim2real": CHECK}


def _refusal(fn):
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message"),
        )
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _api_ids_named(agw, name):
    """Ids of every API in the Region named ``name``, following NextToken."""
    ids, token = [], None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        ids += [a["ApiId"] for a in page.get("Items", []) if a.get("Name") == name]
        token = page.get("NextToken")
        if not token:
            return ids


def _delete_api(agw, api_id):
    def undo():
        try:
            agw.delete_api(ApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An HTTP API takes only ${request.method} ${request.path} as its route selection expression:
    CreateApi and UpdateApi with a body or header expression are refused 400 BadRequestException,
    no API is created, and the stored expression stays the one form, which an update still accepts.
    """
    agw = ctx.client("apigatewayv2")
    refused_name = ctx.unique_name("sim2real-rse-body-")

    # A wrongly accepted create would leave an API under this name: delete whatever the list holds.
    ctx.on_cleanup(
        lambda: [_delete_api(agw, i)() for i in _api_ids_named(agw, refused_name)]
    )
    got = _refusal(
        lambda: agw.create_api(
            Name=refused_name,
            ProtocolType="HTTP",
            RouteSelectionExpression="$request.body.action",
            Tags=_MARK,
        )
    )
    assert got == ("BadRequestException", 400, _REFUSAL), (
        f"CreateApi(HTTP) with $request.body.action must be refused 400 BadRequestException "
        f"{_REFUSAL!r}, got {got!r}"
    )
    stray = _api_ids_named(agw, refused_name)
    assert stray == [], f"the refused CreateApi still created {len(stray)} API(s) under its name"

    # Positive control: the documented form itself is the legal neighbour, stored as sent.
    name = ctx.unique_name("sim2real-rse-http-")
    api = agw.create_api(
        Name=name, ProtocolType="HTTP", RouteSelectionExpression=_ONLY_FORM, Tags=_MARK
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_delete_api(agw, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"ApiId must be 10 lowercase alphanumerics, got a value of length {len(api_id)}"
    )
    assert api.get("RouteSelectionExpression") == _ONLY_FORM, (
        f"CreateApi must answer the expression it stored, got {api.get('RouteSelectionExpression')!r}"
    )

    got = _refusal(
        lambda: agw.update_api(ApiId=api_id, RouteSelectionExpression="$request.header.x-route")
    )
    assert got == ("BadRequestException", 400, _REFUSAL), (
        f"UpdateApi(HTTP) with $request.header.x-route must be refused 400 BadRequestException "
        f"{_REFUSAL!r}, got {got!r}"
    )
    read = agw.get_api(ApiId=api_id)
    assert (read.get("RouteSelectionExpression"), read.get("ProtocolType")) == (_ONLY_FORM, "HTTP"), (
        f"after the refused update GetApi must still show {_ONLY_FORM!r} on an HTTP API, got "
        f"{read.get('RouteSelectionExpression')!r} / {read.get('ProtocolType')!r}"
    )

    # The same update with the one allowed expression succeeds on the same API.
    updated = agw.update_api(ApiId=api_id, RouteSelectionExpression=_ONLY_FORM)
    assert updated.get("RouteSelectionExpression") == _ONLY_FORM, (
        f"UpdateApi with {_ONLY_FORM!r} must be accepted and echo it, got "
        f"{updated.get('RouteSelectionExpression')!r}"
    )
    assert agw.get_api(ApiId=api_id).get("RouteSelectionExpression") == _ONLY_FORM, (
        "GetApi after the accepted update must still show the allowed expression"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

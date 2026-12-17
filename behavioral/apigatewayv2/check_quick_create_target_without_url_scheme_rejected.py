"""quick-create-target-without-url-scheme-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "quick-create-target-without-url-scheme-rejected"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _api_names(agw) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = agw.get_apis(**kwargs)
        names.update(a["Name"] for a in page["Items"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A quick-create Target that is a host and path without a URL scheme is refused, creating no API,
    while the fully qualified https URL creates the HTTP_PROXY integration that a later UpdateApi
    with the scheme-less value leaves unchanged.
    """
    agw = ctx.client("apigatewayv2")

    backend = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-scheme-backend-"),
        ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda i=backend["ApiId"]: agw.delete_api(ApiId=i), "NotFoundException"))
    qualified = backend["ApiEndpoint"] + "/items"
    assert qualified.startswith("https://"), f"the API endpoint is not an https URL: {qualified!r}"
    schemeless = qualified[len("https://"):]

    refused_name = ctx.unique_name("sim2real-agw2-scheme-refused-")
    holder: dict = {}

    def create_refused():
        holder["created"] = agw.create_api(
            Name=refused_name,
            ProtocolType="HTTP",
            Target=schemeless,
            DisableExecuteApiEndpoint=True,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(
            _teardown(lambda i=holder["created"]["ApiId"]: agw.delete_api(ApiId=i), "NotFoundException")
        )
        return holder["created"]

    got = _refusal(create_refused)
    assert got == ("BadRequestException", "Target only supports HTTP Proxy or Lambda Proxy"), (
        f"a Target without a URL scheme was answered {got!r}"
    )
    assert refused_name not in _api_names(agw), "the refused quick create still left an API behind"

    api_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-scheme-control-"),
        ProtocolType="HTTP",
        Target=qualified,
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integrations = [
        (i["IntegrationType"], i["IntegrationUri"]) for i in agw.get_integrations(ApiId=api_id)["Items"]
    ]
    assert integrations == [("HTTP_PROXY", qualified)], (
        f"the fully qualified Target produced integrations {integrations!r}"
    )

    # UpdateApi does not refuse the same value: it answers success and keeps the existing target.
    agw.update_api(ApiId=api_id, Target=schemeless)
    kept = [
        (i["IntegrationType"], i["IntegrationUri"]) for i in agw.get_integrations(ApiId=api_id)["Items"]
    ]
    assert kept == [("HTTP_PROXY", qualified)], (
        f"UpdateApi with a Target lacking a URL scheme left integrations {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

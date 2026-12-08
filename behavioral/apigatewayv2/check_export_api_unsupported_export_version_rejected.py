"""export-api-unsupported-export-version-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-api-unsupported-export-version-rejected"
GROUP = "import-export"
SERVICES = ["apigatewayv2"]

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("ExportApi with an unsupported ExportVersion succeeded")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ExportApi refuses an ExportVersion other than 1.0 with BadRequestException, while the same
    export with 1.0 returns the API's routes.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid-exports-specification.html
    """
    v2 = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-behav-exportver-")
    api = v2.create_api(Name=name, ProtocolType="HTTP", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    integ = v2.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=api["ApiEndpoint"] + "/backend",
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="GET /pets", Target=f"integrations/{integ}")

    def export(version: str):
        return v2.export_api(ApiId=api_id, Specification="OAS30", OutputType="JSON",
                             ExportVersion=version)

    code, message = _refusal(lambda: export("2.0"))
    want = ("BadRequestException", "Version 2.0 is not supported. The latest export version is 1.0.")
    assert (code, message) == want, f"ExportVersion 2.0 answered {(code, message)!r}, expected {want!r}"

    body = export("1.0")["body"]
    doc = json.loads(body.read() if hasattr(body, "read") else body)
    assert (doc.get("info", {}).get("title"), sorted(doc.get("paths", {}))) == (name, ["/pets"]), (
        f"ExportVersion 1.0 exported title {doc.get('info', {}).get('title')!r} paths "
        f"{sorted(doc.get('paths', {}))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

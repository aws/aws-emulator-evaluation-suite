"""update-function-multiline-response-template-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-multiline-response-template-accepted"
GROUP = "function-templates"
SERVICES = ["appsync"]

_REQUEST = '{"version": "2018-05-29", "payload": $util.toJson($ctx.args)}'
_SINGLE_LINE = "$util.toJson($ctx.result)"
_MULTI_LINE = (
    "## the payload is returned with one extra field\n"
    "#set($out = $ctx.result)\n"
    "$util.qr($out.put(\"shaped\", true))\n"
    "$util.toJson($out)\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFunction accepts a response mapping template spanning several lines and stores it
    byte for byte, replacing the single-line template the function was created with.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fn-multiline-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")

    created = appsync.create_function(
        apiId=api_id, name="shapeResult", dataSourceName="passthrough",
        functionVersion="2018-05-29", requestMappingTemplate=_REQUEST,
        responseMappingTemplate=_SINGLE_LINE,
    )["functionConfiguration"]
    function_id = created["functionId"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_function(apiId=api_id, functionId=function_id),
        "NotFoundException"))

    updated = appsync.update_function(
        apiId=api_id, functionId=function_id, name="shapeResult", dataSourceName="passthrough",
        functionVersion="2018-05-29", requestMappingTemplate=_REQUEST,
        responseMappingTemplate=_MULTI_LINE,
    )["functionConfiguration"]
    assert updated["responseMappingTemplate"] == _MULTI_LINE, (
        f"UpdateFunction echoed {updated['responseMappingTemplate']!r}"
    )

    stored = appsync.get_function(apiId=api_id, functionId=function_id)["functionConfiguration"]
    assert stored["responseMappingTemplate"] == _MULTI_LINE, (
        f"GetFunction returned the response template {stored['responseMappingTemplate']!r}"
    )
    assert stored["responseMappingTemplate"].count("\n") == 4, (
        f"the stored template holds {stored['responseMappingTemplate'].count(chr(10))} newlines"
    )
    assert stored["requestMappingTemplate"] == _REQUEST, (
        f"the request template changed to {stored['requestMappingTemplate']!r}"
    )

    evaluated = appsync.evaluate_mapping_template(
        template=stored["responseMappingTemplate"],
        context='{"result": {"id": "item-1"}}',
    )
    assert "error" not in evaluated, f"the stored template failed to evaluate: {evaluated['error']!r}"
    assert evaluated.get("evaluationResult", "").strip() == '{"id":"item-1","shaped":true}', (
        f"the stored template evaluated to {evaluated.get('evaluationResult')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

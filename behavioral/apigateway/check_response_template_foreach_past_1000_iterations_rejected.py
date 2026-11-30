"""response-template-foreach-past-1000-iterations-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-foreach-past-1000-iterations-rejected"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

CONFIG_ERROR = "Execution failed due to configuration error: Unable to transform response"


def _loop_template(upper: int) -> str:
    """A response template that counts the passes of a #foreach over [1..upper]."""
    return (
        "#set($passes = 0)"
        f"#foreach($n in [1..{upper}])#set($passes = $passes + 1)#end"
        '{"passes": $passes}'
    )


def _remove_api(ag, api_id: str):
    def undo() -> None:
        try:
            ag.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _set_loop(ag, api_id: str, resource_id: str, upper: int) -> None:
    ag.put_integration_response(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        statusCode="200",
        responseTemplates={"application/json": _loop_template(upper)},
    )


def _invoke(ag, api_id: str, resource_id: str):
    """(status, body, log lines with their timestamp prefix removed) of a test invocation."""
    answer = ag.test_invoke_method(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        headers={"Content-Type": "application/json"},
    )
    lines = [line.split(" : ", 1)[-1] for line in answer.get("log", "").splitlines()]
    return answer["status"], answer.get("body"), lines


def _counter(ag, api_id: str, parent_id: str, path_part: str, upper: int) -> str:
    """A MOCK GET at ``path_part`` whose response template loops ``upper`` times."""
    resource_id = ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart=path_part)["id"]
    ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="NONE"
    )
    ag.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200"
    )
    _set_loop(ag, api_id, resource_id, upper)
    return resource_id


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A mapping-template #foreach completes 1000 passes, while one needing 1001 fails the
    method with a 500 configuration error until the loop is brought back to 1000.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-vtlloop-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_remove_api(ag, api_id))
    root_id = next(
        r["id"]
        for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
        for r in page["items"]
        if r["path"] == "/"
    )

    within_id = _counter(ag, api_id, root_id, "within", 1000)
    status, body, _ = _invoke(ag, api_id, within_id)
    assert (status, body) == (200, '{"passes": 1000}'), (
        f"a 1000-pass loop answered {status!r} {body!r}, expected 200 and 1000 passes"
    )

    beyond_id = _counter(ag, api_id, root_id, "beyond", 1001)
    status, body, log = _invoke(ag, api_id, beyond_id)
    assert (status, body) == (500, '{"message": "Internal server error"}'), (
        f"a 1001-pass loop answered {status!r} {body!r}, expected the 500 internal server error"
    )
    assert CONFIG_ERROR in log, f"the 1001-pass log has no {CONFIG_ERROR!r} line: {log[-4:]!r}"

    # The neighbouring method keeps working beside the failing one.
    status, body, _ = _invoke(ag, api_id, within_id)
    assert (status, body) == (200, '{"passes": 1000}'), (
        f"the 1000-pass method answered {status!r} {body!r} next to the failing one"
    )

    _set_loop(ag, api_id, beyond_id, 1000)
    status, body, _ = _invoke(ag, api_id, beyond_id)
    assert (status, body) == (200, '{"passes": 1000}'), (
        f"after lowering the loop to 1000 the method answered {status!r} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

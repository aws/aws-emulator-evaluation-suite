"""response-template-foreach-cap-applies-to-each-loop."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-foreach-cap-applies-to-each-loop"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

PER_LOOP = 1000


def _two_loops(first: int, second: int) -> str:
    """Two back-to-back #foreach loops; the body reports how often each one ran."""
    return (
        "#set($a = 0)#set($b = 0)"
        f"#foreach($x in [1..{first}])#set($a = $a + 1)#end"
        f"#foreach($y in [1..{second}])#set($b = $b + 1)#end"
        '{"first": $a, "second": $b}'
    )


def _cleanup_api(ag, api_id: str):
    def undo() -> None:
        try:
            ag.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The 1000-iteration #foreach cap is per loop: two consecutive 1000-pass loops in one
    response template both complete, giving 2000 passes in a single rendering.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-vtltwin-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_cleanup_api(ag, api_id))
    root_id = next(
        r["id"]
        for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
        for r in page["items"]
        if r["path"] == "/"
    )
    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id,
        resourceId=root_id,
        httpMethod="POST",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="POST", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id,
        resourceId=root_id,
        httpMethod="POST",
        statusCode="200",
        responseTemplates={"application/json": _two_loops(PER_LOOP, PER_LOOP)},
    )

    stored = ag.get_integration_response(
        restApiId=api_id, resourceId=root_id, httpMethod="POST", statusCode="200"
    )["responseTemplates"]["application/json"]
    assert stored == _two_loops(PER_LOOP, PER_LOOP), f"stored response template is {stored!r}"

    answer = ag.test_invoke_method(
        restApiId=api_id,
        resourceId=root_id,
        httpMethod="POST",
        body="{}",
        headers={"Content-Type": "application/json"},
    )
    assert answer["status"] == 200, (
        f"two 1000-pass loops answered {answer['status']!r} {answer.get('body')!r}, expected 200"
    )
    counts = json.loads(answer["body"])
    assert counts == {"first": PER_LOOP, "second": PER_LOOP}, (
        f"the loops ran {counts!r} times, expected {PER_LOOP} each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

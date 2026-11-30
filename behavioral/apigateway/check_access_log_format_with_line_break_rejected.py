"""access-log-format-with-line-break-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-format-with-line-break-rejected"
GROUP = "stage-access-logging"
SERVICES = ["apigateway"]

# The same three variables; a line break is legal only as the last character.
_TRAILING_BREAK = "$context.requestId $context.httpMethod $context.status\n"
_INNER_BREAK = "$context.requestId $context.httpMethod\n$context.status"


def _error_of(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the format update was expected to fail, got {res!r}")


def _api_gone(apigw, api_id: str) -> None:
    """Delete the REST API, backing off while the account's DeleteRestApi rate is spent."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(5 * 2**attempt, 40))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access log format is one line: a stage stores a format whose only line break ends it,
    refuses one with a break inside it, and keeps the format it had stored.
    """
    apigw = ctx.client("apigateway")
    made = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-logline-"),
        description="sim2real access log format line break",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = made["id"]
    ctx.on_cleanup(lambda a=api_id: _api_gone(apigw, a))

    apigw.put_method(
        restApiId=api_id, resourceId=made["rootResourceId"], httpMethod="GET",
        authorizationType="AWS_IAM",
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=made["rootResourceId"], httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    stage = "oneline"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    def put_format(value: str):
        return apigw.update_stage(
            restApiId=api_id, stageName=stage,
            patchOperations=[{"op": "replace", "path": "/accessLogSettings/format", "value": value}],
        )

    put_format(_TRAILING_BREAK)
    first = apigw.get_stage(restApiId=api_id, stageName=stage).get("accessLogSettings", {})
    assert first.get("format") == _TRAILING_BREAK, f"stored format is {first.get('format')!r}"

    got = _error_of(lambda: put_format(_INNER_BREAK))
    assert got == (
        "BadRequestException",
        "Access Log format must be single line, new line character is allowed only at end of "
        f"the format: '{_INNER_BREAK}'",
    ), (
        f"a format with a line break gave {got!r}"
    )

    after = apigw.get_stage(restApiId=api_id, stageName=stage).get("accessLogSettings", {})
    assert after.get("format") == _TRAILING_BREAK, (
        f"after the refusal the stored format is {after.get('format')!r}, expected {_TRAILING_BREAK!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

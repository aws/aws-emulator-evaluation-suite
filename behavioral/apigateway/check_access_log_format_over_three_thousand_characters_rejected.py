"""access-log-format-over-three-thousand-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-format-over-three-thousand-characters-rejected"
GROUP = "stage-access-logging"
SERVICES = ["apigateway"]

_LIMIT = 3000
_REQUIRED_VAR = "$context.requestId"


def _sized_format(size: int) -> str:
    """A single-line access log format of exactly ``size`` ASCII characters naming the request id."""
    head = '{"rid":"' + _REQUIRED_VAR + '","pad":"'
    tail = '"}'
    return head + "x" * (size - len(head) - len(tail)) + tail


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_api(apigw, api_id: str) -> None:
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


def _set_format(apigw, api_id: str, stage: str, fmt: str):
    return apigw.update_stage(
        restApiId=api_id,
        stageName=stage,
        patchOperations=[{"op": "replace", "path": "/accessLogSettings/format", "value": fmt}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stage stores an access log format of exactly 3000 characters and refuses one more, leaving
    the stored format as it was: the template size cap is fixed for every account.
    """
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-logfmt-"),
        description="sim2real access log format size",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))

    root_id = api["rootResourceId"]
    apigw.put_method(
        restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="AWS_IAM"
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root_id,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    stage = "logs"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    at_limit = _sized_format(_LIMIT)
    accepted = _set_format(apigw, api_id, stage, at_limit)
    stored = accepted.get("accessLogSettings", {}).get("format")
    assert stored == at_limit, (
        f"UpdateStage answered a {_LIMIT}-character format with one of "
        f"{len(stored or '')} characters: {stored!r:.120}"
    )

    over = _sized_format(_LIMIT + 1)
    got = _refusal(lambda: _set_format(apigw, api_id, stage, over))
    assert got == (
        "BadRequestException",
        f"Access log format must be less than or equal to {_LIMIT} characters",
    ), (
        f"a {_LIMIT + 1}-character access log format gave {got!r}"
    )

    after = apigw.get_stage(restApiId=api_id, stageName=stage)
    kept = after.get("accessLogSettings", {}).get("format")
    assert kept == at_limit, (
        f"after the refused update GetStage reports a {len(kept or '')}-character format, "
        f"expected the {_LIMIT}-character one that was stored before it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

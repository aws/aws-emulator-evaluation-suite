"""access-log-format-cap-counts-supplementary-characters-as-two."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-format-cap-counts-supplementary-characters-as-two"
GROUP = "stage-access-logging"
SERVICES = ["apigateway"]

_CAP = 3000
# U+1F600 lies outside the Basic Multilingual Plane: one code point, two UTF-16 code units.
_ASTRAL = "\U0001F600"
_LEAD = "$context.requestId x"


def _units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def _astral_format(units: int) -> str:
    """A format of exactly ``units`` UTF-16 code units, all but the lead outside the BMP."""
    body, odd = divmod(units - len(_LEAD), 2)
    return _LEAD + "x" * odd + _ASTRAL * body


def _refusal_of(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; returning normally fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused; it returned {reply!r}")


def _delete_api(apigw, api_id: str) -> None:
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The access log format cap counts UTF-16 code units: a format of 3000 units, well under 3000
    code points, is stored, and one of 3001 units is refused with the character-cap message.
    """
    apigw = ctx.client("apigateway")
    rest = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-logastral-"),
        description="sim2real access log format supplementary characters",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = rest["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(apigw, a))

    root = rest["rootResourceId"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    stage = "astral"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    def replace_format(value: str):
        return apigw.update_stage(
            restApiId=api_id,
            stageName=stage,
            patchOperations=[{"op": "replace", "path": "/accessLogSettings/format", "value": value}],
        )

    at_cap = _astral_format(_CAP)
    replace_format(at_cap)
    stored = apigw.get_stage(restApiId=api_id, stageName=stage).get("accessLogSettings", {})
    assert stored.get("format") == at_cap, (
        f"GetStage holds a format of {_units(stored.get('format') or '')} UTF-16 units, expected "
        f"the {_CAP}-unit ({len(at_cap)} code point) one that was stored"
    )

    over = _astral_format(_CAP + 1)
    got = _refusal_of(lambda: replace_format(over))
    assert got == (
        "BadRequestException",
        f"Access log format must be less than or equal to {_CAP} characters",
    ), f"a format of {_CAP + 1} UTF-16 units and {len(over)} code points gave {got!r}"

    kept = apigw.get_stage(restApiId=api_id, stageName=stage).get("accessLogSettings", {})
    assert kept.get("format") == at_cap, (
        f"after the refusal the stored format has {_units(kept.get('format') or '')} UTF-16 units"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

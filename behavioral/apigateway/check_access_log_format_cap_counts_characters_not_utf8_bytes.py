"""access-log-format-cap-counts-characters-not-utf8-bytes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-format-cap-counts-characters-not-utf8-bytes"
GROUP = "stage-access-logging"
SERVICES = ["apigateway"]

_CAP = 3000
# Two UTF-8 bytes per character, so a format at the character cap is far over it in bytes.
_WIDE = "é"


def _wide_format(chars: int) -> str:
    """A format of ``chars`` characters that names the request id and pads with two-byte text."""
    lead = "$context.requestId "
    return lead + _WIDE * (chars - len(lead))


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _remove_api(apigw, api_id: str) -> None:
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The access log format cap counts characters, so 3000 two-byte characters are stored intact
    and read back unchanged, while 3001 of them are refused with the character-cap message.
    """
    apigw = ctx.client("apigateway")
    created = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-logwide-"),
        description="sim2real access log format character count",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(apigw, a))

    apigw.put_method(
        restApiId=api_id,
        resourceId=created["rootResourceId"],
        httpMethod="GET",
        authorizationType="AWS_IAM",
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=created["rootResourceId"],
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    stage = "wide"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    def patch(fmt: str):
        return apigw.update_stage(
            restApiId=api_id,
            stageName=stage,
            patchOperations=[
                {"op": "replace", "path": "/accessLogSettings/format", "value": fmt}
            ],
        )

    full = _wide_format(_CAP)
    patch(full)
    read = apigw.get_stage(restApiId=api_id, stageName=stage)
    fmt = read.get("accessLogSettings", {}).get("format")
    assert fmt == full, (
        f"GetStage returned a format of {len(fmt or '')} characters "
        f"({len((fmt or '').encode())} bytes), expected the {_CAP}-character, "
        f"{len(full.encode())}-byte one that was stored"
    )

    got = _refused(lambda: patch(_wide_format(_CAP + 1)))
    assert got == (
        "BadRequestException",
        f"Access log format must be less than or equal to {_CAP} characters",
    ), f"a {_CAP + 1}-character two-byte format gave {got!r}"

    again = apigw.get_stage(restApiId=api_id, stageName=stage)
    kept = again.get("accessLogSettings", {}).get("format")
    assert kept == full, (
        f"the refused update changed the stored format to {len(kept or '')} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

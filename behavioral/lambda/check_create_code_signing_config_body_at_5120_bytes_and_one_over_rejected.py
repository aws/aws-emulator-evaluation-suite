"""create-code-signing-config-body-at-5120-bytes-and-one-over-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-code-signing-config-body-at-5120-bytes-and-one-over-rejected"
GROUP = "code-signing"
SERVICES = ["lambda"]

_MAX_BODY = 5120


def _gone_ok(undo, *gone):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refused(call) -> tuple[int, str, str]:
    """(HTTP status, code, message) AWS refused ``call`` with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"],
                err.get("Message", ""))
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _described(lam, description: str) -> list[str]:
    """Ids of the Region's code signing configs that carry ``description``."""
    ids = []
    for page in lam.get_paginator("list_code_signing_configs").paginate():
        ids += [c["CodeSigningConfigId"] for c in page["CodeSigningConfigs"]
                if c.get("Description") == description]
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCodeSigningConfig accepts a JSON body of exactly 5120 bytes and stores its long publisher
    ARN unchanged, and refuses a 5121-byte body with a 413 RequestEntityTooLargeException, storing none.
    """
    lam = ctx.client("lambda", config=Config(parameter_validation=False))
    sizes: list[int] = []
    lam.meta.events.register(
        "before-send.lambda.CreateCodeSigningConfig",
        lambda request, **_: sizes.append(len(request.body)),
    )
    profile = ctx.unique_name("sim2real_cscbody_").replace("-", "_")
    head = f"arn:aws:signer:{ctx.region}:{ctx.account}:/signing-profiles/{profile}/"

    def request(description: str, body_bytes: int) -> dict:
        def shaped(pad: int) -> dict:
            return {"AllowedPublishers": {"SigningProfileVersionArns": [head + "k" * pad]},
                    "Description": description, "Tags": {"sim2real": CHECK}}
        return shaped(body_bytes - len(json.dumps(shaped(0)).encode()))

    fits = request(ctx.unique_name("sim2real-cscbody-fits-"), _MAX_BODY)
    made = lam.create_code_signing_config(**fits)["CodeSigningConfig"]
    csc_arn = made["CodeSigningConfigArn"]
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_code_signing_config(CodeSigningConfigArn=csc_arn),
                            "ResourceNotFoundException"))
    assert sizes == [_MAX_BODY], f"the accepted create sent bodies of {sizes!r} bytes"

    stored = lam.get_code_signing_config(CodeSigningConfigArn=csc_arn)["CodeSigningConfig"]
    want = fits["AllowedPublishers"]["SigningProfileVersionArns"]
    got = stored["AllowedPublishers"]["SigningProfileVersionArns"]
    assert got == want, f"the stored publisher ARNs have lengths {[len(a) for a in got]!r}"
    assert stored["Description"] == fits["Description"], (
        f"the stored description is {stored['Description']!r}"
    )

    over_desc = ctx.unique_name("sim2real-cscbody-over-")
    over = request(over_desc, _MAX_BODY + 1)
    refusal = _refused(lambda: lam.create_code_signing_config(**over))
    assert sizes[-1] == _MAX_BODY + 1, f"the refused create sent a body of {sizes[-1]!r} bytes"
    assert refusal == (
        413, "RequestEntityTooLargeException",
        f"Request must be smaller than {_MAX_BODY} bytes for the CreateCodeSigningConfig operation",
    ), f"a {_MAX_BODY + 1}-byte body answered {refusal!r}"
    leaked = _described(lam, over_desc)
    assert leaked == [], f"the refused create left {len(leaked)} config(s) with its description"

    lam.delete_code_signing_config(CodeSigningConfigArn=csc_arn)
    gone = _refused(lambda: lam.get_code_signing_config(CodeSigningConfigArn=csc_arn))
    assert gone == (
        404, "ResourceNotFoundException",
        f"The Lambda code signing configuration {csc_arn} can not be found.",
    ), f"the deleted config answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

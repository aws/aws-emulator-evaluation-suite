"""create-registry-description-over-256-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-registry-description-over-256-rejected"
GROUP = "validation"
SERVICES = ["schemas"]

_LIMIT = 256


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _description(length: int) -> str:
    unit = "catalogue-of-order-events;"
    return (unit * (length // len(unit) + 1))[:length]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRegistry refuses a 257-character Description and creates nothing, while a 256-character
    one is accepted and DescribeRegistry returns that Description, name and Tags as sent.
    """
    schemas = ctx.client("schemas")
    labels = {"sim2real": CHECK, "domain": "orders"}

    control = ctx.unique_name("sim2real-regdesc-ok-")
    at_limit = _description(_LIMIT)
    made = schemas.create_registry(RegistryName=control, Description=at_limit, Tags=labels)
    ctx.on_cleanup(
        _teardown(lambda n=control: schemas.delete_registry(RegistryName=n), "NotFoundException")
    )
    registry_form = (
        rf"arn:aws[a-z-]*:schemas:{re.escape(ctx.region)}:{ctx.account}:registry/{re.escape(control)}"
    )
    assert re.fullmatch(registry_form, made["RegistryArn"]), (
        f"CreateRegistry returned ARN {made['RegistryArn']!r}, not registry/{control}"
    )
    read = schemas.describe_registry(RegistryName=control)
    assert read["RegistryName"] == control, f"RegistryName read back as {read['RegistryName']!r}"
    assert read["RegistryArn"] == made["RegistryArn"], (
        f"DescribeRegistry ARN {read['RegistryArn']!r} differs from the create's ARN"
    )
    assert read["Description"] == at_limit, (
        f"a {_LIMIT}-character Description read back with length {len(read.get('Description', ''))}"
    )
    assert read["Tags"] == labels, f"Tags read back as {read.get('Tags')!r}, sent {labels!r}"

    refused = ctx.unique_name("sim2real-regdesc-long-")
    # Registered first: if the over-long create is wrongly accepted, the registry is still removed.
    ctx.on_cleanup(
        _teardown(lambda n=refused: schemas.delete_registry(RegistryName=n), "NotFoundException")
    )
    code, message = _refusal(
        lambda: schemas.create_registry(
            RegistryName=refused, Description=_description(_LIMIT + 1), Tags=labels
        )
    )
    assert (code, message) == ("BadRequestException", "Malformed request."), (
        f"a {_LIMIT + 1}-character Description was refused with {code!r}: {message!r}"
    )

    absent_code, _ = _refusal(lambda: schemas.describe_registry(RegistryName=refused))
    assert absent_code == "NotFoundException", (
        f"after the refused create, DescribeRegistry of its name answered {absent_code!r}"
    )

    retried = schemas.create_registry(RegistryName=refused, Description=at_limit, Tags=labels)
    assert retried["RegistryName"] == refused, (
        f"the same name with a {_LIMIT}-character Description gave {retried['RegistryName']!r}"
    )
    reread = schemas.describe_registry(RegistryName=refused)
    assert reread["Description"] == at_limit, (
        f"the retried registry's Description read back with length {len(reread.get('Description', ''))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

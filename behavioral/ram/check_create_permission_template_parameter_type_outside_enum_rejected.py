"""create-permission-template-parameter-type-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-permission-template-parameter-type-outside-enum-rejected'
GROUP = 'permissions'
SERVICES = ['ram']

_RESOURCE_TYPE = "ssm:Parameter"
_TEMPLATE = json.dumps({
    "Effect": "Allow",
    "Action": ["ssm:GetParameter"],
    "Condition": {"StringEquals": {"aws:PrincipalTag/team": "@{team}"}},
})
_DESCRIPTION = "Team tag value of the principals allowed to read"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _declare(param_type: str) -> list[dict]:
    return [{"name": "team", "type": param_type, "description": _DESCRIPTION}]


def _create(ctx, ram, name: str, param_type: str) -> dict:
    made = ram.create_permission(
        name=name, resourceType=_RESOURCE_TYPE, policyTemplate=_TEMPLATE,
        permissionTemplateParameters=_declare(param_type),
        tags=[{"key": "sim2real", "value": CHECK}],
    )["permission"]
    ctx.on_cleanup(_teardown(lambda arn=made["arn"]: ram.delete_permission(permissionArn=arn),
                             "UnknownResourceException"))
    return made


def _refused(ctx, ram, name: str, param_type: str) -> tuple[str, str]:
    """(code, message) of a create that must be refused; an accepted create is deleted, then fails."""
    try:
        made = _create(ctx, ram, name, param_type)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreatePermission accepted parameter type {param_type!r}: {made!r}")


def _lookup_error(ram, arn: str) -> tuple[str, str]:
    try:
        found = ram.get_permission(permissionArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"GetPermission found a permission that was refused: {found!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePermission refuses a template parameter typed outside STRING and STRING_LIST and
    stores nothing under that name, while the same declaration typed STRING or STRING_LIST is kept.
    """
    ram = ctx.client("ram")

    for allowed in ("STRING", "STRING_LIST"):
        name = ctx.unique_name("sim2real-behav-ramok-")
        made = _create(ctx, ram, name, allowed)
        detail = ram.get_permission(permissionArn=made["arn"])["permission"]
        declared = [(p["name"], p["type"]) for p in detail.get("permissionTemplateParameters", [])]
        assert declared == [("team", allowed)], (
            f"GetPermission declares {declared!r} for a permission created with type {allowed!r}"
        )
        assert detail["status"] == "ATTACHABLE", f"new permission status is {detail['status']!r}"
        arn_prefix = made["arn"].rsplit("/", 1)[0]

    for bad in ("NUMBER", "string"):
        name = ctx.unique_name("sim2real-behav-rambad-")
        code, msg = _refused(ctx, ram, name, bad)
        assert code == "InvalidParameterException", f"type {bad!r} was refused with {code!r}: {msg!r}"
        # The allowed types are listed as a set, whose order is not fixed.
        allowed_msgs = {
            f"Parameter 'team' has invalid type '{bad}'. Allowed types: [STRING, STRING_LIST]",
            f"Parameter 'team' has invalid type '{bad}'. Allowed types: [STRING_LIST, STRING]",
        }
        assert msg in allowed_msgs, f"type {bad!r} was refused with message {msg!r}"

        missing_arn = f"{arn_prefix}/{name}"
        code, msg = _lookup_error(ram, missing_arn)
        assert (code, msg) == (
            "UnknownResourceException", f"The permission {missing_arn} does not exist."
        ), f"reading the refused permission answered {code!r}: {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

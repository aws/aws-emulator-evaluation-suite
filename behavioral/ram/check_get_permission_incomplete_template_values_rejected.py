"""get-permission-incomplete-template-values-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-permission-incomplete-template-values-rejected"
GROUP = "parameterized-permissions"
SERVICES = ["ram"]

_TEMPLATE = {
    "Effect": "Allow",
    "Action": ["ssm:GetParameter"],
    "Condition": {"StringEquals": {"aws:PrincipalTag/squad": "@{squads}",
                                   "aws:PrincipalTag/tier": "@{tier}"}},
}
_DECLARED = [
    {"name": "squads", "type": "STRING_LIST", "description": "squad tag values that may read"},
    {"name": "tier", "type": "STRING", "description": "tier tag value that may read"},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _preview(ram, arn: str, supplied: list) -> dict:
    out = ram.get_permission(permissionArn=arn, permissionTemplateParameters=supplied)
    return json.loads(out["permission"]["permission"])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rendering preview needs a value for every declared parameter, one value for a STRING and
    only declared names; each break is refused while the complete set renders.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram = ctx.client("ram")
    arn = ram.create_permission(
        name=ctx.unique_name("sim2real-rpv-"), resourceType="ssm:Parameter",
        policyTemplate=json.dumps(_TEMPLATE), permissionTemplateParameters=_DECLARED,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=arn),
                             "UnknownResourceException"))

    complete = [{"name": "squads", "values": ["blue"]}, {"name": "tier", "values": ["gold"]}]
    ok = _preview(ram, arn, complete)
    assert ok["Condition"] == {"StringEquals": {"aws:PrincipalTag/squad": "blue",
                                                "aws:PrincipalTag/tier": "gold"}}, (
        f"the complete value set rendered {ok['Condition']!r}"
    )

    mismatch = f"The specified managed permission template parameter names do not match for {arn}"
    missing = _refusal(lambda: _preview(ram, arn, complete[:1]))
    assert missing == ("InvalidParameterException", mismatch), (
        f"omitting the declared tier parameter gave {missing!r}"
    )

    doubled = [complete[0], {"name": "tier", "values": ["gold", "silver"]}]
    two = _refusal(lambda: _preview(ram, arn, doubled))
    arity = (f"Parameter 'tier' is declared as STRING and must contain exactly one value, "
             f"but {len(doubled[1]['values'])} values were provided.")
    assert two == ("InvalidParameterException", arity), (
        f"two values for the STRING parameter tier gave {two!r}"
    )

    extra = complete + [{"name": "region", "values": ["west"]}]
    unknown = _refusal(lambda: _preview(ram, arn, extra))
    assert unknown == ("InvalidParameterException", mismatch), (
        f"an undeclared parameter name gave {unknown!r}"
    )

    raw = json.loads(ram.get_permission(permissionArn=arn)["permission"]["permission"])
    assert raw["Condition"] == _TEMPLATE["Condition"], (
        f"the refused previews changed the stored template to {raw['Condition']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

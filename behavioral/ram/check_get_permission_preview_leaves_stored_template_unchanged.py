"""get-permission-preview-leaves-stored-template-unchanged."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-permission-preview-leaves-stored-template-unchanged"
GROUP = "parameterized-permissions"
SERVICES = ["ram"]

_TEMPLATE = {
    "Effect": "Allow",
    "Action": ["ssm:GetParameter"],
    "Condition": {"StringEquals": {"aws:PrincipalTag/@{tagkey}": "@{teams}"}},
}
_DECLARED = [
    {"name": "tagkey", "type": "STRING", "description": "principal tag key compared"},
    {"name": "teams", "type": "STRING_LIST", "description": "team names allowed"},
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


def _preview(ram, arn: str, tagkey: str, teams: list) -> dict:
    supplied = [{"name": "tagkey", "values": [tagkey]}, {"name": "teams", "values": teams}]
    doc = ram.get_permission(permissionArn=arn, permissionTemplateParameters=supplied)
    return json.loads(doc["permission"]["permission"])["Condition"]["StringEquals"]


def _sorted_values(cond: dict) -> dict:
    return {k: sorted(v if isinstance(v, list) else [v]) for k, v in cond.items()}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPermission with template values renders them into the returned policy only: the stored
    template keeps its placeholders, and a later preview renders from it, not from the earlier one.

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

    first = _sorted_values(_preview(ram, arn, "unit", ["amber", "birch"]))
    assert first == {"aws:PrincipalTag/unit": ["amber", "birch"]}, (
        f"the first preview rendered {first!r}"
    )

    stored = ram.get_permission(permissionArn=arn)["permission"]
    assert json.loads(stored["permission"]) == _TEMPLATE, (
        f"after a preview the stored template reads {stored['permission']!r}, expected the "
        f"template with its placeholders"
    )
    assert (stored["version"], stored["defaultVersion"]) == ("1", True), (
        f"after a preview the default read is version {stored['version']!r} "
        f"default={stored['defaultVersion']!r}"
    )
    pinned = ram.get_permission(permissionArn=arn, permissionVersion=1)["permission"]
    assert json.loads(pinned["permission"]) == _TEMPLATE, (
        f"after a preview version 1 reads {pinned['permission']!r}"
    )
    versions = sorted(v["version"]
                      for v in ram.list_permission_versions(permissionArn=arn)["permissions"])
    assert versions == ["1"], f"after a preview the permission lists versions {versions!r}"

    second = _sorted_values(_preview(ram, arn, "dept", ["cedar"]))
    assert second == {"aws:PrincipalTag/dept": ["cedar"]}, (
        f"a second preview with other values rendered {second!r}, expected only the values "
        f"it supplied"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

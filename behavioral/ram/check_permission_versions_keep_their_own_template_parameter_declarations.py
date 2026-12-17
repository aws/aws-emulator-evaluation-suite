"""permission-versions-keep-their-own-template-parameter-declarations."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "permission-versions-keep-their-own-template-parameter-declarations"
GROUP = "parameterized-permissions"
SERVICES = ["ram"]

_V1_DECL = [
    {"name": "owners", "type": "STRING_LIST", "description": "owner tag values granted read"},
]
_V1_COND = {"StringEquals": {"aws:PrincipalTag/owner": "@{owners}"}}
_V2_DECL = [
    {"name": "owners", "type": "STRING_LIST", "description": "owner tag values granted list"},
    {"name": "zone", "type": "STRING", "description": "zone tag value granted list"},
]
_V2_COND = {"StringEquals": {"aws:PrincipalTag/owner": "@{owners}",
                             "aws:PrincipalTag/zone": "@{zone}"}}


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


def _template(actions: list, cond: dict) -> str:
    return json.dumps({"Effect": "Allow", "Action": actions, "Condition": cond})


def _declared(detail: dict) -> list:
    return sorted((d["name"], d["type"], d["description"])
                  for d in detail.get("permissionTemplateParameters", []))


def _triples(decl: list) -> list:
    return sorted((d["name"], d["type"], d["description"]) for d in decl)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPermission lists the name, type and description of each declared parameter for the version
    read, so a new version's declarations replace the default's while the old version keeps its own.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram = ctx.client("ram")
    arn = ram.create_permission(
        name=ctx.unique_name("sim2real-rpd-"), resourceType="ssm:Parameter",
        policyTemplate=_template(["ssm:GetParameter"], _V1_COND),
        permissionTemplateParameters=_V1_DECL, tags=[{"key": "sim2real", "value": CHECK}],
    )["permission"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=arn),
                             "UnknownResourceException"))

    first = ram.get_permission(permissionArn=arn)["permission"]
    assert _declared(first) == _triples(_V1_DECL), (
        f"version 1 declares {_declared(first)!r}, expected {_triples(_V1_DECL)!r}"
    )

    made = ram.create_permission_version(
        permissionArn=arn, policyTemplate=_template(["ssm:GetParameters"], _V2_COND),
        permissionTemplateParameters=_V2_DECL,
    )["permission"]
    assert made["version"] == "2", f"the new version is numbered {made['version']!r}"

    default = ram.get_permission(permissionArn=arn)["permission"]
    assert (default["version"], default["defaultVersion"]) == ("2", True), (
        f"a versionless read returned version {default['version']!r} "
        f"default={default['defaultVersion']!r}, expected the new version 2 as default"
    )
    assert _declared(default) == _triples(_V2_DECL), (
        f"the default version declares {_declared(default)!r}, expected {_triples(_V2_DECL)!r}"
    )
    assert json.loads(default["permission"])["Condition"] == _V2_COND, (
        f"the default version's template is {default['permission']!r}"
    )

    old = ram.get_permission(permissionArn=arn, permissionVersion=1)["permission"]
    assert (old["version"], old["defaultVersion"]) == ("1", False), (
        f"reading version 1 returned version {old['version']!r} default={old['defaultVersion']!r}"
    )
    assert _declared(old) == _triples(_V1_DECL), (
        f"version 1 now declares {_declared(old)!r}, expected its own {_triples(_V1_DECL)!r}"
    )
    rendered = ram.get_permission(
        permissionArn=arn, permissionVersion=1,
        permissionTemplateParameters=[{"name": "owners", "values": ["ops"]}],
    )["permission"]
    cond = json.loads(rendered["permission"])["Condition"]
    assert cond == {"StringEquals": {"aws:PrincipalTag/owner": "ops"}}, (
        f"version 1 rendered with only its own parameter gave {cond!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

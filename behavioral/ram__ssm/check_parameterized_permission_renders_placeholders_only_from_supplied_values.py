"""parameterized-permission-renders-placeholders-only-from-supplied-values."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameterized-permission-renders-placeholders-only-from-supplied-values"
GROUP = "parameterized-permissions"
SERVICES = ["ram", "ssm"]

_CONDITION = {"StringEquals": {"aws:PrincipalTag/team": "@{teams}",
                               "aws:PrincipalTag/stage": "@{stage}"}}
_DECLARED = [
    {"name": "teams", "type": "STRING_LIST", "description": "team tag values allowed to read"},
    {"name": "stage", "type": "STRING", "description": "stage tag value allowed to read"},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_share(ram, share_arn: str) -> None:
    """Delete the share and wait until RAM reports it DELETED, so its permission can go."""
    ram.delete_resource_share(resourceShareArn=share_arn)
    deadline = time.monotonic() + 60
    while True:
        shares = ram.get_resource_shares(resourceOwner="SELF", resourceShareArns=[share_arn])[
            "resourceShares"]
        if not shares or shares[0]["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the resource share never reached DELETED: {shares!r}")
        time.sleep(2)


def _policy(ram, arn: str, values=None) -> dict:
    """The permission's policy document, rendered from ``values`` when they are given."""
    kwargs = {"permissionArn": arn}
    if values is not None:
        kwargs["permissionTemplateParameters"] = [
            {"name": k, "values": v} for k, v in values.items()]
    return json.loads(ram.get_permission(**kwargs)["permission"]["permission"])


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A permission with template parameters returns its raw @{name} placeholders when read with no
    values, renders a list or a single string from supplied values, and a share of the check's own
    Parameter Store parameter keeps the values it was given.

    Reference: https://docs.aws.amazon.com/ram/latest/userguide/parameterized-managed-permissions.html
    """
    ram, ssm = ctx.client("ram"), ctx.client("ssm")
    perm_name = ctx.unique_name("sim2real-xsvc-pp-")
    share_name = ctx.unique_name("sim2real-xsvc-ppshare-")
    param_name = "/" + ctx.unique_name("sim2real-xsvc-ppparam-")

    ssm.put_parameter(Name=param_name, Value="shared-config", Type="String", Tier="Advanced",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param_name), "ParameterNotFound"))
    param_arn = ssm.get_parameter(Name=param_name)["Parameter"]["ARN"]

    template = {"Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:GetParameters"],
                "Condition": _CONDITION}
    made = ram.create_permission(
        name=perm_name, resourceType="ssm:Parameter", policyTemplate=json.dumps(template),
        permissionTemplateParameters=_DECLARED, tags=[{"key": "sim2real", "value": CHECK}],
    )["permission"]
    perm_arn = made["arn"]
    ctx.on_cleanup(_teardown(lambda: ram.delete_permission(permissionArn=perm_arn),
                             "UnknownResourceException"))

    detail = ram.get_permission(permissionArn=perm_arn)["permission"]
    declared = sorted((d["name"], d["type"]) for d in detail.get("permissionTemplateParameters", []))
    assert declared == [("stage", "STRING"), ("teams", "STRING_LIST")], (
        f"GetPermission declares template parameters {declared!r}, expected stage and teams"
    )
    raw = json.loads(detail["permission"])
    assert raw.get("Condition") == _CONDITION, (
        f"with no values GetPermission returned condition {raw.get('Condition')!r}, "
        f"expected the unresolved placeholders {_CONDITION!r}"
    )

    two = _policy(ram, perm_arn, {"teams": ["payments", "analytics"], "stage": ["prod"]})
    assert two.get("Condition") == {"StringEquals": {
        "aws:PrincipalTag/team": ["payments", "analytics"], "aws:PrincipalTag/stage": "prod"}}, (
        f"two team values rendered condition {two.get('Condition')!r}, expected a list of both "
        f"teams and the single stage string"
    )
    one = _policy(ram, perm_arn, {"teams": ["payments"], "stage": ["dev"]})
    assert one.get("Condition") == {"StringEquals": {
        "aws:PrincipalTag/team": "payments", "aws:PrincipalTag/stage": "dev"}}, (
        f"one team value rendered condition {one.get('Condition')!r}, expected single strings"
    )
    again = json.loads(ram.get_permission(permissionArn=perm_arn)["permission"]["permission"])
    assert again.get("Condition") == _CONDITION, (
        f"rendering previews changed the stored template: it now reads {again.get('Condition')!r}"
    )

    share_arn = ram.create_resource_share(
        name=share_name, resourceArns=[param_arn], allowExternalPrincipals=False,
        permissionArns=[perm_arn], tags=[{"key": "sim2real", "value": CHECK}],
        permissionTemplateParameters=[{"permissionArn": perm_arn, "permissionTemplateParameters": [
            {"name": "teams", "values": ["payments"]}, {"name": "stage", "values": ["prod"]}]}],
    )["resourceShare"]["resourceShareArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_share(ram, share_arn), "UnknownResourceException"))

    deadline = time.monotonic() + 90
    while True:
        listed = ram.list_resources(resourceOwner="SELF", resourceShareArns=[share_arn])["resources"]
        if listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the share never listed the check's own parameter")
        time.sleep(2)
    assert [(r["arn"], r["type"]) for r in listed] == [(param_arn, "ssm:Parameter")], (
        f"the share lists resources {[(r.get('arn'), r.get('type')) for r in listed]!r}, "
        f"expected only the check's own parameter as ssm:Parameter"
    )

    perms = ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
    supplied = {(p["arn"], tuple(sorted((v["name"], tuple(v.get("values", [])))
                                        for v in p.get("permissionTemplateParameters", []))))
                for p in perms}
    assert supplied == {(perm_arn, (("stage", ("prod",)), ("teams", ("payments",))))}, (
        f"the share reports permissions and values {supplied!r}, expected the check's permission "
        f"with stage=prod and teams=payments"
    )
    stored = ssm.get_parameter(Name=param_name)["Parameter"]["Value"]
    assert stored == "shared-config", f"sharing changed the parameter value to {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

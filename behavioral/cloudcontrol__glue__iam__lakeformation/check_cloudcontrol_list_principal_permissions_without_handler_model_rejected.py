"""cloudcontrol-list-principal-permissions-without-handler-model-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-list-principal-permissions-without-handler-model-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "glue", "iam", "lakeformation"]

_TYPE = "AWS::LakeFormation::PrincipalPermissions"
_PREFIX = f"Missing or invalid ResourceModel property in {_TYPE} list handler request input."


def _refusal(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that is answered raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _cc_principals(cc, resource: dict) -> set:
    """Principals Cloud Control lists as holding a grant on ``resource``, read from every page."""
    seen, kwargs = set(), {"TypeName": _TYPE, "ResourceModel": json.dumps({"Resource": resource})}
    while True:
        page = cc.list_resources(**kwargs)
        for desc in page["ResourceDescriptions"]:
            props = json.loads(desc["Properties"])
            assert json.loads(props["ResourceIdentifier"])["Database"] == resource["Database"], (
                f"Cloud Control listed a grant on another resource: {props!r}")
            seen.add(json.loads(props["PrincipalIdentifier"])["DataLakePrincipalIdentifier"])
        if not page.get("NextToken"):
            return seen
        kwargs["NextToken"] = page["NextToken"]


def _lf_grants(lf, resource: dict) -> dict:
    """``{principal: sorted permissions}`` Lake Formation itself lists on ``resource``."""
    grants, kwargs = {}, {"Resource": resource}
    while True:
        page = lf.list_permissions(**kwargs)
        for row in page["PrincipalResourcePermissions"]:
            grants[row["Principal"]["DataLakePrincipalIdentifier"]] = sorted(row["Permissions"])
        if not page.get("NextToken"):
            return grants
        kwargs["NextToken"] = page["NextToken"]


def _revoke_if_held(lf, principal: str, resource: dict) -> None:
    """Revoke CREATE_TABLE from ``principal`` when Lake Formation still lists it as held."""
    if principal in _lf_grants(lf, resource):
        lf.revoke_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                              Resource=resource, Permissions=["CREATE_TABLE"])


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResources on AWS::LakeFormation::PrincipalPermissions without the Resource model its list
    handler requires, or with an incomplete one, is InvalidRequestException naming the missing key;
    with it, the list serves exactly the grants Lake Formation holds on that database.
    """
    cc = ctx.client("cloudcontrol")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    lf = ctx.client("lakeformation")

    got = _refusal(lambda: cc.list_resources(TypeName=_TYPE))
    want = ("InvalidRequestException",
            f"{_PREFIX}Required property:  (#: required key [Resource] not found)")
    assert got == want, f"listing with no ResourceModel: expected {want!r}, got {got!r}"

    database = ctx.unique_name("sim2real-xsvc-ccppdb-").lower().replace("-", "_")
    got = _refusal(lambda: cc.list_resources(TypeName=_TYPE, ResourceModel=json.dumps(
        {"Resource": {"Database": {"CatalogId": ctx.account}}})))
    want = ("InvalidRequestException",
            f"{_PREFIX}Required property:  (#/Resource/Database: required key [Name] not found)")
    assert got == want, f"listing with a Database lacking Name: expected {want!r}, got {got!r}"

    resource = {"Database": {"CatalogId": ctx.account, "Name": database}}
    before = cc.list_resources(TypeName=_TYPE, ResourceModel=json.dumps({"Resource": resource}))
    assert (before["ResourceDescriptions"], before.get("NextToken")) == ([], None), (
        f"grants listed on a database not yet created: {before['ResourceDescriptions']!r}")

    role = ctx.unique_name("sim2real-xsvc-ccpprole-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "glue.amazonaws.com"}}]}),
        Tags=[{"Key": "sim2real", "Value": role}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    principal = iam.get_role(RoleName=role)["Role"]["Arn"]
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _revoke_if_held(lf, principal, resource),
                             "EntityNotFoundException"))

    # A new role reaches Lake Formation's principal check after IAM propagates (seconds), so
    # only that refusal is retried, a bounded number of times with backoff.
    pause = 2.0
    for attempt in range(8):
        try:
            lf.grant_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                                 Resource=resource, Permissions=["CREATE_TABLE"])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("InvalidInputException",
                                                 f"Invalid principal, arn: {principal}") or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)

    held = _lf_grants(lf, resource)
    assert held.get(principal) == ["CREATE_TABLE"], (
        f"Lake Formation lists the role's grant as {held.get(principal)!r}")
    listed = _cc_principals(cc, resource)
    assert listed == set(held), (
        f"Cloud Control lists {len(listed)} principals on the database, Lake Formation "
        f"{len(held)}; the role listed by Cloud Control: {principal in listed!r}")

    lf.revoke_permissions(Principal={"DataLakePrincipalIdentifier": principal}, Resource=resource,
                          Permissions=["CREATE_TABLE"])
    after = _cc_principals(cc, resource)
    assert principal not in after and after == set(_lf_grants(lf, resource)), (
        f"after the revoke Cloud Control lists {len(after)} principals, the role among them: "
        f"{principal in after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

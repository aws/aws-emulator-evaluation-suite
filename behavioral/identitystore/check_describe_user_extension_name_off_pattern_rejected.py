"""describe-user-extension-name-off-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-user-extension-name-off-pattern-rejected"
GROUP = "validation"
SERVICES = ["identitystore", "sso-admin"]

_STORE_ID = re.compile(
    r"^(d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)
_RESOURCE_ID = re.compile(
    r"^([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$"
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_store(ctx, sso) -> str:
    """Create this check's Identity Center instance and return its identity store id once ACTIVE."""
    arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceArn"]

    def drop() -> None:
        _teardown(lambda: sso.delete_instance(InstanceArn=arn), "ResourceNotFoundException")()
        deadline = time.monotonic() + 45
        while any(i["InstanceArn"] == arn for i in sso.list_instances()["Instances"]):
            if time.monotonic() > deadline:
                raise AssertionError("the deleted Identity Center instance still lists after 45s")
            time.sleep(2)

    ctx.on_cleanup(drop)
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 300.0) - 60)
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store = desc["IdentityStoreId"]
            assert _STORE_ID.match(store), f"IdentityStoreId is not an identity store id: {store!r}"
            return store
        if time.monotonic() > deadline:
            raise AssertionError(f"own instance never became ACTIVE: status {desc.get('Status')!r}")
        time.sleep(2)


def _describe_refusal(ids, store: str, uid: str, names: list) -> tuple[str, str]:
    try:
        got = ids.describe_user(IdentityStoreId=store, UserId=uid, Extensions=names)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"describe_user with {names!r} was expected to be refused: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """DescribeUser refuses an extension name off the aws:identitystore:[a-z]{1,20} pattern and an
    unsupported on-pattern one (ValidationException); aws:identitystore:enterprise returns its data.
    """
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    store = _own_store(ctx, sso)
    enterprise = {"employeeNumber": "4471", "costCenter": "12", "department": "Field Survey"}
    uid = ids.create_user(
        IdentityStoreId=store, UserName=ctx.unique_name("sim2real-ext-").lower(),
        DisplayName="Richard Roe", Name={"GivenName": "Richard", "FamilyName": "Roe"},
        Extensions={"aws:identitystore:enterprise": enterprise},
    )["UserId"]
    ctx.on_cleanup(_teardown(lambda: ids.delete_user(IdentityStoreId=store, UserId=uid),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.match(uid), f"UserId is not a resource id: {uid!r}"

    plain = ids.describe_user(IdentityStoreId=store, UserId=uid)
    assert "Extensions" not in plain, (
        f"a read naming no extension should carry none, got {plain.get('Extensions')!r}"
    )
    wanted = ids.describe_user(IdentityStoreId=store, UserId=uid,
                               Extensions=["aws:identitystore:enterprise"])
    assert wanted.get("Extensions") == {"aws:identitystore:enterprise": enterprise}, (
        f"the enterprise extension should read back as stored, got {wanted.get('Extensions')!r}"
    )

    for name in ("aws:identitystore:Enterprise", "aws:identitystore:enterprise2"):
        got = _describe_refusal(ids, store, uid, [name])
        assert got == ("ValidationException", (
            f"1 validation error detected: Value '[{name}]' at 'extensions' failed to satisfy "
            "constraint: Member must satisfy constraint: [Member must have length less than or "
            "equal to 50, Member must have length greater than or equal to 1, Member must satisfy "
            "regular expression pattern: aws:identitystore:[a-z]{1,20}, Member must not be null]"
        )), f"the off-pattern extension name {name!r} gave {got!r}"

    got = _describe_refusal(ids, store, uid, ["aws:identitystore:payroll"])
    assert got == ("ValidationException",
                   "Request contains unsupported extension name. Please validate your request."), (
        f"an on-pattern but unsupported extension name gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

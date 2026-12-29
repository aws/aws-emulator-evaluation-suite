"""create-user-address-formatted-off-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-address-formatted-off-pattern-rejected"
GROUP = "validation"
SERVICES = ["identitystore", "sso-admin"]

_STORE_ID = re.compile(
    r"^(d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$"
)
_RESOURCE_ID = re.compile(
    r"^([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$"
)

_TEXT_CLASS = "[\\p{L}\\p{M}\\p{S}\\p{N}\\p{P}%s\\t\\n\\r \u00a0\u3000]+"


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


def _refusal(ctx, ids, store: str, call) -> tuple[str, str]:
    """``(code, message)`` of a create_user expected to fail; a user it makes anyway is deleted."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    uid = made["UserId"]
    ctx.on_cleanup(_teardown(lambda: ids.delete_user(IdentityStoreId=store, UserId=uid),
                             "ResourceNotFoundException"))
    raise AssertionError(f"create_user was expected to be refused but returned a user: {made!r}")


def _lookup_refusal(ids, store: str, user_name: str) -> tuple[str, str]:
    try:
        found = ids.get_user_id(
            IdentityStoreId=store,
            AlternateIdentifier={"UniqueAttribute": {"AttributePath": "userName",
                                                     "AttributeValue": user_name}},
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refused user name resolves to a user: {found.get('UserId')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateUser refuses an Addresses[].Formatted holding a control or a format character with a
    ValidationException and stores no user; with an ideographic space instead it is stored as sent.
    """
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    store = _own_store(ctx, sso)
    base = "1 Example Street\nAny Town"

    def create(name: str, text: str):
        return lambda: ids.create_user(
            IdentityStoreId=store, UserName=name, DisplayName="Jane Doe",
            Name={"GivenName": "Jane", "FamilyName": "Doe"},
            Addresses=[{"Formatted": text, "Type": "work"}],
        )

    good_name = ctx.unique_name("sim2real-fmt-ok-").lower()
    good_text = base + "\u3000OR"
    uid = create(good_name, good_text)()["UserId"]
    ctx.on_cleanup(_teardown(lambda: ids.delete_user(IdentityStoreId=store, UserId=uid),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.match(uid), f"UserId is not a resource id: {uid!r}"
    stored = ids.describe_user(IdentityStoreId=store, UserId=uid).get("Addresses")
    assert stored == [{"Formatted": good_text, "Type": "work"}], (
        f"the accepted address should read back as sent, got {stored!r}"
    )

    control_name = ctx.unique_name("sim2real-fmt-cc-").lower()
    got = _refusal(ctx, ids, store, create(control_name, base + "\x01OR"))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'addresses.1.member.formatted' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: " + _TEXT_CLASS % "\\p{Cf}"
    )), f"a control character in Formatted gave {got!r}"

    format_name = ctx.unique_name("sim2real-fmt-cf-").lower()
    got = _refusal(ctx, ids, store, create(format_name, base + "\u200bOR"))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'addresses.1.formatted' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: " + _TEXT_CLASS % ""
    )), f"a zero-width space in Formatted gave {got!r}"

    for refused in (control_name, format_name):
        got = _lookup_refusal(ids, store, refused)
        assert got == ("ResourceNotFoundException", "USER not found."), (
            f"looking up the refused user name gave {got!r}"
        )
    resolved = ids.get_user_id(
        IdentityStoreId=store,
        AlternateIdentifier={"UniqueAttribute": {"AttributePath": "userName",
                                                 "AttributeValue": good_name}},
    )["UserId"]
    assert resolved == uid, f"the accepted user name resolved to a different user: {resolved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

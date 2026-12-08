"""object-type-attribute-values-rejects-a-field-of-another-object-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-type-attribute-values-rejects-a-field-of-another-object-type"
GROUP = "validation"
SERVICES = ["customer-profiles"]

# The refusal for a field the object type does not define, its resource names as placeholders.
_NOT_FOUND = "Attribute colour not found for ObjectType {object_type} and Domain {domain}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_domain(cp, domain, budget_s):
    """Delete the domain and wait until it reads not found, so its key outlives it."""
    try:
        cp.delete_domain(DomainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cp.get_domain(DomainName=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain} still readable {budget_s}s after DeleteDomain")
        time.sleep(2)


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _await_values(ctx, cp, domain, object_type, attribute, want):
    """Poll until the attribute lists ``want``; a not-yet-indexed attribute answers BadRequestException."""
    deadline = time.monotonic() + max(60.0, min(240.0, ctx.time_left() - 90))
    last, pause = None, 1.0
    while True:
        try:
            last = cp.list_object_type_attribute_values(
                DomainName=domain, ObjectTypeName=object_type, AttributeName=attribute
            )
            if {i["Value"] for i in last.get("Items", [])} == want:
                return last["Items"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException":
                raise
            last = exc.response["Error"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{object_type}.{attribute} never listed {sorted(want)}; last {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjectTypeAttributeValues refuses a field that only a sibling object type of the domain
    defines with BadRequestException, while the field still lists under its own type.
    """
    cp = ctx.client("customer-profiles")
    kms = ctx.client("kms")
    domain = ctx.unique_name("sim2real-behav-cpox-")
    orders = ctx.unique_name("sim2real_behav_ord_").replace("-", "_")
    devices = ctx.unique_name("sim2real_behav_dev_").replace("-", "_")

    key_arn = kms.create_key(
        Description="sim2real-behav customer-profiles data store key",
        Tags=[{"TagKey": "sim2real", "TagValue": "object-type-attribute-scope"}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))
    cp.create_domain(
        DomainName=domain, DefaultExpirationDays=3, DefaultEncryptionKey=key_arn,
        DataStore={"Enabled": True}, Tags={"sim2real": "object-type-attribute-scope"},
    )
    ctx.on_cleanup(lambda: _delete_domain(cp, domain, max(30.0, min(120.0, ctx.time_left()))))

    for name, field in ((orders, "sku"), (devices, "colour")):
        cp.put_profile_object_type(
            DomainName=domain, ObjectTypeName=name, Description="synthetic", AllowProfileCreation=True,
            Fields={
                "owner": {"Source": "_source.owner", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
                field: {"Source": f"_source.{field}", "Target": f"_profile.Attributes.{field}", "ContentType": "STRING"},
            },
            Keys={
                "owner": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["owner"]}],
                field: [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": [field]}],
            },
            Tags={"sim2real": "object-type-attribute-scope"},
        )
    cp.put_profile_object(
        DomainName=domain, ObjectTypeName=orders, Object=json.dumps({"owner": "owner-3003", "sku": "kettle-01"})
    )
    cp.put_profile_object(
        DomainName=domain, ObjectTypeName=devices, Object=json.dumps({"owner": "owner-3003", "colour": "teal"})
    )

    own = _await_values(ctx, cp, domain, devices, "colour", {"teal"})
    assert [i["Value"] for i in own] == ["teal"], f"the device type's own colour values were {own!r}"
    _await_values(ctx, cp, domain, orders, "sku", {"kettle-01"})

    code, message = _error(lambda: cp.list_object_type_attribute_values(
        DomainName=domain, ObjectTypeName=orders, AttributeName="colour"
    ))
    assert code == "BadRequestException", f"listing a sibling type's field gave {code!r}: {message!r}"
    assert message == _NOT_FOUND.format(object_type=orders, domain=domain), (
        f"the refusal does not follow the template {_NOT_FOUND!r}: {message!r}"
    )

    orders_type = cp.get_profile_object_type(DomainName=domain, ObjectTypeName=orders)
    assert set(orders_type["Fields"]) == {"owner", "sku"}, (
        f"the refusal changed the order type's fields: {sorted(orders_type['Fields'])!r}"
    )
    again = _await_values(ctx, cp, domain, devices, "colour", {"teal"})
    assert [i["Value"] for i in again] == ["teal"], f"colour under its own type after the refusal: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

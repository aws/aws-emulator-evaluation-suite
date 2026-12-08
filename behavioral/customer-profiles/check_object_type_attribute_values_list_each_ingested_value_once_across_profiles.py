"""object-type-attribute-values-list-each-ingested-value-once-across-profiles."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-type-attribute-values-list-each-ingested-value-once-across-profiles"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]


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


def _values(cp, domain, object_type, attribute):
    items, token = [], None
    while True:
        page = cp.list_object_type_attribute_values(
            DomainName=domain, ObjectTypeName=object_type, AttributeName=attribute,
            **({"NextToken": token} if token else {}),
        )
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items


def _await(ctx, read, done, what):
    """Poll ``read`` until ``done`` holds; a not-yet-indexed attribute answers BadRequestException."""
    deadline = time.monotonic() + max(60.0, min(240.0, ctx.time_left() - 90))
    last, pause = None, 1.0
    while True:
        try:
            last = read()
            if done(last):
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException":
                raise
            last = exc.response["Error"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjectTypeAttributeValues lists each ingested value once across profiles, keeps both values
    while the merged profile holds one, and adds a value a later object brings.
    """
    cp = ctx.client("customer-profiles")
    kms = ctx.client("kms")
    domain = ctx.unique_name("sim2real-behav-cpot-")
    object_type = ctx.unique_name("sim2real_behav_cpot_").replace("-", "_")

    key_arn = kms.create_key(
        Description="sim2real-behav customer-profiles data store key",
        Tags=[{"TagKey": "sim2real", "TagValue": "object-type-attribute-values"}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))
    cp.create_domain(
        DomainName=domain, DefaultExpirationDays=3, DefaultEncryptionKey=key_arn,
        DataStore={"Enabled": True}, Tags={"sim2real": "object-type-attribute-values"},
    )
    ctx.on_cleanup(lambda: _delete_domain(cp, domain, max(30.0, min(120.0, ctx.time_left()))))

    cp.put_profile_object_type(
        DomainName=domain, ObjectTypeName=object_type, Description="purchases", AllowProfileCreation=True,
        Fields={
            "buyer": {"Source": "_source.buyer", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "sku": {"Source": "_source.sku", "Target": "_profile.Attributes.sku", "ContentType": "STRING"},
        },
        Keys={
            "buyer": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["buyer"]}],
            "sku": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["sku", "buyer"]}],
        },
        Tags={"sim2real": "object-type-attribute-values"},
    )

    def put(buyer, sku):
        cp.put_profile_object(
            DomainName=domain, ObjectTypeName=object_type, Object=json.dumps({"buyer": buyer, "sku": sku})
        )

    put("buyer-1001", "kettle-01")
    put("buyer-1001", "teapot-02")
    first = _await(
        ctx, lambda: _values(cp, domain, object_type, "sku"),
        lambda items: {i["Value"] for i in items} == {"kettle-01", "teapot-02"}, "both skus listed",
    )
    assert len(first) == 2, f"two ingested skus were listed {len(first)} times: {first!r}"

    # The two objects merge into one profile in no documented order, so either value may win there.
    held = _await(
        ctx, lambda: cp.list_profile_attribute_values(DomainName=domain, AttributeName="Attributes.sku"),
        lambda r: len(r.get("Items", [])) == 1, "the profile holding a single sku",
    )
    kept = held["Items"][0]["Value"]
    assert kept in {"kettle-01", "teapot-02"}, f"the profile holds a sku never ingested: {held!r}"

    put("buyer-2002", "kettle-01")
    put("buyer-2002", "mug-03")
    after = _await(
        ctx, lambda: _values(cp, domain, object_type, "sku"),
        lambda items: {i["Value"] for i in items} == {"kettle-01", "teapot-02", "mug-03"}, "three skus listed",
    )
    listed = sorted(i["Value"] for i in after)
    assert listed == ["kettle-01", "mug-03", "teapot-02"], f"a repeated value was not listed once: {listed!r}"
    buyers = _await(
        ctx, lambda: _values(cp, domain, object_type, "buyer"),
        lambda items: {i["Value"] for i in items} == {"buyer-1001", "buyer-2002"}, "both buyers listed",
    )
    assert len(buyers) == 2, f"buyer values were not distinct: {buyers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

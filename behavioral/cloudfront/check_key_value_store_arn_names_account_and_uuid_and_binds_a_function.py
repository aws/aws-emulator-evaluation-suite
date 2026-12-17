"""key-value-store-arn-names-account-and-uuid-and-binds-a-function."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-arn-names-account-and-uuid-and-binds-a-function"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_CODE = b"function handler(event) { return event.request; }\n"
#: Upper bound on a new key value store leaving PROVISIONING.
_READY_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _function_config(store_arn: str) -> dict:
    return {
        "Comment": "sim2real key value store binding",
        "Runtime": "cloudfront-js-2.0",
        "KeyValueStoreAssociations": {"Quantity": 1, "Items": [{"KeyValueStoreARN": store_arn}]},
    }


def _wait_ready(cf, name: str) -> dict:
    deadline = time.monotonic() + _READY_S
    while True:
        described = cf.describe_key_value_store(Name=name)
        if described["KeyValueStore"]["Status"] == "READY":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(
                f"key value store still {described['KeyValueStore']['Status']!r} after {_READY_S}s"
            )
        time.sleep(2)


def _delete_function(cf, name: str) -> None:
    cf.delete_function(Name=name, IfMatch=cf.describe_function(Name=name)["ETag"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DescribeKeyValueStore's ARN is the account, the constant key-value-store and the store's
    128-bit UUID id; a function binds that ARN, and is refused one naming a UUID never created.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-get-reference.html
    """
    cf = ctx.client("cloudfront")
    store = ctx.unique_name("sim2real-cfkvs-arn-")
    cf.create_key_value_store(Name=store, Comment="sim2real arn shape")
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_key_value_store(
            Name=store, IfMatch=cf.describe_key_value_store(Name=store)["ETag"]),
        "EntityNotFound"))
    described = _wait_ready(cf, store)["KeyValueStore"]

    store_id = described["Id"]
    parsed = uuid.UUID(store_id)
    assert str(parsed) == store_id and parsed.int.bit_length() <= 128, (
        f"the store id {store_id!r} is not a canonical 128-bit UUID"
    )
    arn = described["ARN"]
    match = re.fullmatch(r"arn:(aws[a-z-]*):cloudfront::(\d{12}):key-value-store/(.+)", arn)
    assert match, f"the store ARN is not arn:<partition>:cloudfront::<account>:key-value-store/<id>: {arn!r}"
    assert match.group(2) == ctx.account, "the store ARN names an account other than the caller's"
    assert match.group(3) == store_id, (
        f"the store ARN ends in {match.group(3)!r}, not the store's id {store_id!r}"
    )

    bound = ctx.unique_name("sim2real-cfkvs-fn-")
    cf.create_function(Name=bound, FunctionConfig=_function_config(arn), FunctionCode=_CODE)
    ctx.on_cleanup(_teardown(lambda: _delete_function(cf, bound), "NoSuchFunctionExists"))
    items = cf.describe_function(Name=bound)["FunctionSummary"]["FunctionConfig"][
        "KeyValueStoreAssociations"]["Items"]
    assert [i["KeyValueStoreARN"] for i in items] == [arn], (
        f"the bound function lists {len(items)} association(s), expected exactly the store's ARN"
    )

    # Same account and form, a UUID derived from this run's name that no store carries.
    ghost_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{store}.example.com"))
    ghost_arn = f"arn:{match.group(1)}:cloudfront::{ctx.account}:key-value-store/{ghost_id}"
    unbound = ctx.unique_name("sim2real-cfkvs-ghost-")
    # Registered first so a target that wrongly accepts the create still cleans it up.
    ctx.on_cleanup(_teardown(lambda: _delete_function(cf, unbound), "NoSuchFunctionExists"))
    got = _refusal(lambda: cf.create_function(
        Name=unbound, FunctionConfig=_function_config(ghost_arn), FunctionCode=_CODE))
    want = ("InvalidArgument",
            f"The parameter KeyValueStoreAssociationArn is invalid; {ghost_arn} was not found.")
    assert got == want, f"a function naming a store that does not exist was refused with {got!r}"
    absent = _refusal(lambda: cf.describe_function(Name=unbound))
    assert absent[0] == "NoSuchFunctionExists", (
        f"the refused create left a function behind: DescribeFunction gave {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

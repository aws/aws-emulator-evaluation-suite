"""vvd-on-demand-table-with-provisioned-throughput-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-on-demand-table-with-provisioned-throughput-rejected"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PROVISIONED table switched to PAY_PER_REQUEST while still naming a ProvisionedThroughput
    block is refused with ValidationException and stays PROVISIONED; the identical switch without
    the stray block then succeeds.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-bill-")
    ctx.on_cleanup(lambda: _drop(ddb, name))
    keys = {"AttributeDefinitions": [{"AttributeName": "PK", "AttributeType": "S"}],
            "KeySchema": [{"AttributeName": "PK", "KeyType": "HASH"}]}

    ddb.create_table(TableName=name, BillingMode="PROVISIONED",
                      ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
                      Tags=[{"Key": "sim2real-check", "Value": CHECK}], **keys)
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    mode = _wait_billing_mode(ddb, name, "PROVISIONED")
    assert mode == "PROVISIONED", f"positive control: the new table bills as {mode!r}"

    code, message = _error(lambda: ddb.update_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}))
    assert code == "ValidationException", f"switch with a stray throughput block raised {code!r}"
    expected = (
        "One or more parameter values were invalid: ProvisionedThroughput cannot be specified "
        "when BillingMode is PAY_PER_REQUEST"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    mode = _wait_billing_mode(ddb, name, "PROVISIONED")
    assert mode == "PROVISIONED", f"the refused switch must leave the table provisioned, got {mode!r}"

    ddb.update_table(TableName=name, BillingMode="PAY_PER_REQUEST")
    mode = _wait_billing_mode(ddb, name, "PAY_PER_REQUEST")
    assert mode == "PAY_PER_REQUEST", f"the restored switch bills as {mode!r}"


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """The (code, message) of fn()'s rejection; raises if fn() succeeds, since an unexpected
    acceptance is the strongest finding a negative can make and must not be reported as a
    code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it: {result!r}")


def _wait_billing_mode(ddb, name: str, want: str, deadline_s: int = 240) -> str:
    """Poll DescribeTable until the table is ACTIVE; return the settled BillingMode.

    BillingModeSummary is absent until a table has been PAY_PER_REQUEST at least once, so its
    absence on an ACTIVE table means PROVISIONED.
    """
    end = time.time() + deadline_s
    while time.time() < end:
        t = ddb.describe_table(TableName=name)["Table"]
        if t["TableStatus"] == "ACTIVE":
            summary = t.get("BillingModeSummary")
            return summary["BillingMode"] if summary else "PROVISIONED"
        time.sleep(3)
    raise AssertionError(f"{name} never settled to ACTIVE within {deadline_s}s, still {want} pending")


def _drop(ddb, name: str) -> None:
    """Delete a table, retrying while it is still CREATING/UPDATING; raises on any other failure."""
    end = time.time() + 120
    while time.time() < end:
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(3)
    raise AssertionError(f"could not delete table {name}: still in use after the deadline")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

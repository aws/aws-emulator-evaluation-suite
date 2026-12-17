"""ops-item-dedup-key-delete-on-update-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ops-item-dedup-key-delete-on-update-rejected"
GROUP = "opscenter"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _dedup(value: str) -> dict:
    return {"Type": "SearchableString", "Value": json.dumps({"dedupString": value})}


def _error(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _stated(exc: ClientError) -> tuple[str, str]:
    """(code, message) with the trailing service and request-id annotation removed."""
    error = exc.response["Error"]
    return error["Code"], error["Message"].split(" (Service: ", 1)[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateOpsItem refuses to delete an OpsItem's deduplication key and keeps it, while deleting
    another operational data key from the same item succeeds.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-working-deduplication.html
    """
    ssm = ctx.client("ssm")
    original = ctx.unique_name("sim2real-dedup-held-")
    item = ssm.create_ops_item(
        Title=ctx.unique_name("sim2real-dedup-drop-"), Source="sim2real",
        Description="sim2real item whose deduplication key stays",
        OperationalData={"/aws/dedup": _dedup(original),
                         "scratch": {"Type": "String", "Value": "removable"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_ops_item(OpsItemId=item),
                             "OpsItemNotFoundException"))

    ssm.update_ops_item(OpsItemId=item, OperationalDataToDelete=["scratch"])

    refused = _error(lambda: ssm.update_ops_item(
        OpsItemId=item, OperationalDataToDelete=["/aws/dedup"]))
    got = _stated(refused)
    assert got == (
        "OpsItemInvalidParameterException",
        "Dedup object in the Operational data cannot be updated.",
    ), f"deleting the deduplication key answered {got!r}"

    data = ssm.get_ops_item(OpsItemId=item)["OpsItem"]["OperationalData"]
    assert sorted(data) == ["/aws/dedup"], (
        f"after deleting 'scratch' and the refused delete the item holds keys {sorted(data)!r}"
    )
    assert json.loads(data["/aws/dedup"]["Value"]) == {"dedupString": original}, (
        f"the kept deduplication data is {data['/aws/dedup']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""create-ops-item-operational-data-reserved-key-prefix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ops-item-operational-data-reserved-key-prefix-rejected"
GROUP = "validation"
SERVICES = ["ssm"]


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


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected CreateOpsItem to be refused, but it succeeded: {result!r}")


def _ids_titled(ssm, title: str) -> list[str]:
    """Every OpsItem id DescribeOpsItems lists under exactly ``title``."""
    found = []
    pages = ssm.get_paginator("describe_ops_items").paginate(
        OpsItemFilters=[{"Key": "Title", "Values": [title], "Operator": "Equal"}]
    )
    for page in pages:
        found.extend(s["OpsItemId"] for s in page["OpsItemSummaries"] if s["Title"] == title)
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateOpsItem refuses an OperationalData key beginning with the reserved prefix "aws" and
    files nothing, while the neighbouring key "awRunbook" is accepted and read back.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateOpsItem.html
    """
    ssm = ctx.client("ssm")
    source = ctx.unique_name("sim2real-src-")
    value = {"Value": "restart the ingest worker pool", "Type": "String"}

    def request(title: str, key: str) -> dict:
        return {
            "Title": title,
            "Source": source,
            "Description": f"Ingest backlog alert for {title}",
            "OperationalData": {key: value},
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }

    control_title = ctx.unique_name("sim2real-ctl-")
    control_id = ssm.create_ops_item(**request(control_title, "awRunbook"))["OpsItemId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_ops_item(OpsItemId=control_id), "OpsItemNotFoundException")
    )

    refused_title = ctx.unique_name("sim2real-bad-")

    def attempt():
        out = ssm.create_ops_item(**request(refused_title, "awsRunbook"))
        ctx.on_cleanup(
            _teardown(lambda: ssm.delete_ops_item(OpsItemId=out["OpsItemId"]),
                      "OpsItemNotFoundException")
        )
        return out

    code, message, request_id = _refusal(attempt)
    expected = (
        "One or more Operational data keys includes the following forbidden strings: "
        "'/amazon', '/aws', '/amzn', '/ssm', 'amazon', 'aws', 'ssm', or 'amzn'. "
        "(Service: AmazonSSM; Status Code: 400; Error Code: OpsItemInvalidParameterException; "
        f"Request ID: {request_id}; Proxy: null)"
    )
    assert (code, message) == ("OpsItemInvalidParameterException", expected), (
        f"the reserved key awsRunbook was refused with {(code, message)!r}, "
        f"expected {('OpsItemInvalidParameterException', expected)!r}"
    )

    # The control proves DescribeOpsItems indexes a new item before absence is read through it.
    deadline = time.monotonic() + 90
    while control_id not in _ids_titled(ssm, control_title):
        if time.monotonic() > deadline:
            raise AssertionError("the filed control OpsItem never appeared in DescribeOpsItems")
        time.sleep(2)
    stray = _ids_titled(ssm, refused_title)
    assert stray == [], f"the refused request still filed {len(stray)} OpsItem(s)"

    got = ssm.get_ops_item(OpsItemId=control_id)["OpsItem"]
    assert got.get("OperationalData") == {"awRunbook": value}, (
        f"the control read back OperationalData {got.get('OperationalData')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

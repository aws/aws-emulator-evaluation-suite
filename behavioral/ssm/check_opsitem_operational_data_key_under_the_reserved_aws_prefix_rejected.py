"""opsitem-operational-data-key-under-the-reserved-aws-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opsitem-operational-data-key-under-the-reserved-aws-prefix-rejected"
GROUP = "opscenter"
SERVICES = ["ssm"]

_FORBIDDEN = (
    "One or more Operational data keys includes the following forbidden strings: "
    "'/amazon', '/aws', '/amzn', '/ssm', 'amazon', 'aws', 'ssm', or 'amzn'."
)


def _titled(ssm, title: str) -> set:
    found = set()
    filters = [{"Key": "Title", "Values": [title], "Operator": "Equal"}]
    for page in ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=filters):
        found.update(s["OpsItemId"] for s in page["OpsItemSummaries"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """OperationalData keys under /aws are reserved: a DynamoDB table ARN filed under
    /aws/table is refused and creates nothing, while the same ARN under /aws/resources is
    accepted.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateOpsItem.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-opskey-")
    # OpsCenter stores the ARN as text and never resolves it, so the table need not exist.
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}"
    value = json.dumps([{"arn": table_arn}])

    def create(key: str):
        return ssm.create_ops_item(
            Title=name, Source="dynamodb", Description="Hot partition on the sessions table",
            OperationalData={key: {"Value": value, "Type": "SearchableString"}},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    try:
        accepted = create("/aws/table")
    except ClientError as exc:
        # The message may end in a request-scoped "(Service: ...)" suffix; the rule text precedes it.
        text = exc.response["Error"]["Message"].split(" (Service: AmazonSSM;")[0]
        got = (exc.response["Error"]["Code"], text)
    else:
        ctx.on_cleanup(lambda: ssm.delete_ops_item(OpsItemId=accepted["OpsItemId"]))
        raise AssertionError(f"a key under the reserved /aws prefix was accepted: {accepted!r}")
    assert got == ("OpsItemInvalidParameterException", _FORBIDDEN), (
        f"the reserved key answered {got!r}")

    control_id = create("/aws/resources")["OpsItemId"]
    ctx.on_cleanup(lambda: ssm.delete_ops_item(OpsItemId=control_id))

    deadline = time.monotonic() + 90
    while True:
        found = _titled(ssm, name)
        if control_id in found or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert found == {control_id}, (
        f"OpsItems titled for this run: {len(found)}, control listed: {control_id in found}; "
        "expected only the accepted one")
    stored = ssm.get_ops_item(OpsItemId=control_id)["OpsItem"]["OperationalData"]
    assert sorted(stored) == ["/aws/resources"], f"the control stored keys {sorted(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

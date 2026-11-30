"""opsitem-related-dynamodb-table-is-found-by-the-resource-id-filter."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "opsitem-related-dynamodb-table-is-found-by-the-resource-id-filter"
GROUP = "opscenter"
SERVICES = ["ssm"]

# Identical ResourceId reads required after the twin is searchable before its absence counts.
_STEADY_READS = 3


def _ids(ssm, filters: list) -> set:
    found = set()
    for page in ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=filters):
        found.update(s["OpsItemId"] for s in page["OpsItemSummaries"])
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DynamoDB table ARN under the /aws/resources key makes the table a related resource:
    the ResourceId filter finds that OpsItem, not a twin holding the name as other data.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-create-OpsItems-manually.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-opsrel-")
    # OpsCenter stores the ARN as text and never resolves it, so the table need not exist.
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}"

    linked = json.dumps([{"arn": table_arn}])
    common = {"Title": name, "Source": "dynamodb", "Priority": 3,
              "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    related_id = ssm.create_ops_item(
        Description="Throttled writes reported on the orders table",
        OperationalData={"/aws/resources": {"Value": linked, "Type": "SearchableString"}},
        **common,
    )["OpsItemId"]
    ctx.on_cleanup(lambda: ssm.delete_ops_item(OpsItemId=related_id))
    twin_id = ssm.create_ops_item(
        Description="Same report with no related resource",
        OperationalData={"tableName": {"Value": name, "Type": "SearchableString"}},
        **common,
    )["OpsItemId"]
    ctx.on_cleanup(lambda: ssm.delete_ops_item(OpsItemId=twin_id))

    item = ssm.get_ops_item(OpsItemId=related_id)["OpsItem"]
    stored = item["OperationalData"]["/aws/resources"]
    assert stored["Type"] == "SearchableString", f"/aws/resources came back typed {stored['Type']!r}"
    assert json.loads(stored["Value"]) == [{"arn": table_arn}], (
        f"/aws/resources came back as {stored['Value']!r}, expected only the table ARN")

    # The twin's own data search is the control: once it lists the twin, the twin is indexed,
    # so its absence from the ResourceId search is a result rather than lag.
    twin_pair = json.dumps({"key": "tableName", "value": name}, separators=(",", ":"))
    by_twin_data = [{"Key": "OperationalData", "Operator": "Equal", "Values": [twin_pair]}]
    # ResourceId takes only Contains, on 2 to 20 characters: the name's unique suffix, which the
    # twin also carries, but only as ordinary data.
    by_resource = [{"Key": "ResourceId", "Values": [name[-12:]], "Operator": "Contains"}]
    deadline = time.monotonic() + 60
    reads: list = []
    while True:
        twin_found = twin_id in _ids(ssm, by_twin_data)
        linked_ids = _ids(ssm, by_resource)
        reads = reads + [linked_ids] if twin_found and related_id in linked_ids else []
        steady = len(reads) >= _STEADY_READS and all(r == reads[-1] for r in reads[-_STEADY_READS:])
        if steady or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert twin_found, "the OperationalData filter on tableName never listed the twin OpsItem"
    assert related_id in linked_ids, (
        f"the ResourceId filter on the table name's suffix did not find the OpsItem naming it "
        f"({len(linked_ids)} other match(es))")
    assert steady, f"the ResourceId filter gave {len(reads)} read(s) that never held steady"
    assert twin_id not in linked_ids, (
        "the ResourceId filter on the table name's suffix also found the OpsItem that never named it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

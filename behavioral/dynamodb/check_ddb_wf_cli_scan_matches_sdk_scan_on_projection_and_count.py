"""ddb-wf-cli-scan-matches-sdk-scan-on-projection-and-count."""
from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ddb-wf-cli-scan-matches-sdk-scan-on-projection-and-count"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`aws dynamodb scan` with a projection and `--consistent-read` reaches the same Count,
    ScannedCount and items as the SDK's `Scan` on the same table, honouring the projection
    (withholding `timestamp`) through the CLI's own request and response handling too.
    """
    require_tools("aws")
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    argv = ["aws", "dynamodb", "scan", "--table-name", name, "--region", ctx.region,
            "--projection-expression", "id,workflowId,#s",
            "--expression-attribute-names", '{"#s":"status"}',
            # --consistent-read on BOTH routes: an eventually consistent read taken straight after
            # the seeding can legitimately come back short, and the claim here is that the two
            # CLIENTS agree, not that DynamoDB has converged.
            "--consistent-read",
            "--output", "json"]
    proc = subprocess.run(argv, env=ctx.subprocess_env(), capture_output=True, text=True,
                          timeout=120)
    assert proc.returncode == 0, (
        f"`aws dynamodb scan` exited {proc.returncode}: {proc.stderr[-400:]!r}"
    )
    cli = json.loads(proc.stdout)
    sdk = ddb.scan(TableName=name, ProjectionExpression="id,workflowId,#s",
                   ExpressionAttributeNames={"#s": "status"}, ConsistentRead=True)

    assert cli["Count"] == sdk["Count"] == len(_ITEMS), (
        f"the CLI reported Count {cli['Count']!r} and the SDK {sdk['Count']!r}; both must be "
        f"{len(_ITEMS)}"
    )
    assert cli["ScannedCount"] == sdk["ScannedCount"] == len(_ITEMS), (
        f"the CLI reported ScannedCount {cli['ScannedCount']!r} and the SDK "
        f"{sdk['ScannedCount']!r}; both must be {len(_ITEMS)}"
    )
    normalise = lambda items: sorted(  # noqa: E731 - a local shape helper, not a policy
        (i["id"]["S"], i["workflowId"]["S"], i["status"]["S"]) for i in items)
    assert normalise(cli["Items"]) == normalise(sdk["Items"]), (
        f"the CLI read {normalise(cli['Items'])!r} and the SDK {normalise(sdk['Items'])!r} from "
        f"the same table through the same projection"
    )
    want = sorted((i, w, s) for i, _t, w, s in _ITEMS)
    assert normalise(cli["Items"]) == want, (
        f"the CLI route read {normalise(cli['Items'])!r}, expected {want!r}"
    )
    shapes = [sorted(i) for i in cli["Items"]]
    assert shapes == [["id", "status", "workflowId"]] * len(_ITEMS), (
        f"the CLI route returned attributes {shapes!r}; the projection must be honoured through "
        f"the CLI too, withholding `timestamp`"
    )


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-cli-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=name, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

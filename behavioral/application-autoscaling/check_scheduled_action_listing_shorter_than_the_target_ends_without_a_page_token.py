"""scheduled-action-listing-shorter-than-the-target-ends-without-a-page-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-listing-shorter-than-the-target-ends-without-a-page-token"
GROUP = "scheduled-actions"
SERVICES = ["application-autoscaling"]

_NAMESPACE = "dynamodb"
_DIMENSION = "dynamodb:table:WriteCapacityUnits"


def _drop_table(ddb, table):
    """Delete the table, waiting out an in-progress update; only not-found counts as gone."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


def _drop_target(aas, resource_id):
    try:
        aas.deregister_scalable_target(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectNotFoundException":
            raise


def _page(aas, resource_id, **extra):
    return aas.describe_scheduled_actions(
        ServiceNamespace=_NAMESPACE, ResourceId=resource_id, **extra
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DescribeScheduledActions page shorter than the target's action count holds exactly
    MaxResults distinct actions and carries no NextToken; a page as large as the count lists them all.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/describe-scheduled-scaling.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")

    table = ctx.unique_name("sim2real-aas-satrunc-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    resource_id = f"table/{table}"
    aas.register_scalable_target(
        ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION,
        MinCapacity=1, MaxCapacity=5,
    )
    ctx.on_cleanup(lambda: _drop_target(aas, resource_id))

    names = {"weekly-mon", "weekly-tue", "weekly-wed", "weekly-thu"}
    for minute, name in enumerate(sorted(names)):
        aas.put_scheduled_action(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION,
            ScheduledActionName=name, Schedule=f"cron({minute} 4 ? * SUN *)",
            ScalableTargetAction={"MinCapacity": 1, "MaxCapacity": 3},
        )

    for size in (1, 3):
        page = _page(aas, resource_id, MaxResults=size)
        listed = [a["ScheduledActionName"] for a in page["ScheduledActions"]]
        assert len(listed) == size and len(set(listed)) == size and set(listed) <= names, (
            f"MaxResults={size} listed {listed!r}; expected {size} distinct of {sorted(names)!r}"
        )
        assert not page.get("NextToken"), (
            f"MaxResults={size} over {len(names)} actions carried a NextToken; "
            "a short page ends the listing"
        )

    full = _page(aas, resource_id, MaxResults=len(names))
    listed = sorted(a["ScheduledActionName"] for a in full["ScheduledActions"])
    assert listed == sorted(names) and not full.get("NextToken"), (
        f"MaxResults={len(names)} listed {listed!r} with NextToken "
        f"{'present' if full.get('NextToken') else 'absent'}; expected {sorted(names)!r}, no token"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

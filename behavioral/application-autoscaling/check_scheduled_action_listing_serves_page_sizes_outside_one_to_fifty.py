"""scheduled-action-listing-serves-page-sizes-outside-one-to-fifty."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-action-listing-serves-page-sizes-outside-one-to-fifty"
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
    """DescribeScheduledActions serves a MaxResults outside the documented 1 to 50 instead of
    refusing it: 51 lists every action of the target like 50 does, and 0 lists none, with no token.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DescribeScheduledActions.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")

    table = ctx.unique_name("sim2real-aas-sapage-")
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

    names = {"weekly-mon", "weekly-wed", "weekly-fri"}
    for minute, name in enumerate(sorted(names)):
        aas.put_scheduled_action(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION,
            ScheduledActionName=name, Schedule=f"cron({minute} 4 ? * SUN *)",
            ScalableTargetAction={"MinCapacity": 1, "MaxCapacity": 3},
        )

    for size in (50, 51):
        page = _page(aas, resource_id, MaxResults=size)
        listed = sorted(a["ScheduledActionName"] for a in page["ScheduledActions"])
        assert listed == sorted(names) and not page.get("NextToken"), (
            f"MaxResults={size} listed {listed!r} with NextToken "
            f"{'present' if page.get('NextToken') else 'absent'}; expected each of "
            f"{sorted(names)!r} once and no token"
        )

    empty = _page(aas, resource_id, MaxResults=0)
    assert empty["ScheduledActions"] == [] and not empty.get("NextToken"), (
        f"MaxResults=0 listed {len(empty['ScheduledActions'])} actions with NextToken "
        f"{'present' if empty.get('NextToken') else 'absent'}; expected an empty page and no token"
    )

    stored = sorted(a["ScheduledActionName"] for a in _page(aas, resource_id)["ScheduledActions"])
    assert stored == sorted(names), (
        f"a listing without MaxResults holds {stored!r}, expected {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

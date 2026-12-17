"""http-and-eventbridge-data-sources-read-back-alike-by-get-and-list."""
from __future__ import annotations

import json
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-and-eventbridge-data-sources-read-back-alike-by-get-and-list"
GROUP = "data-sources"
SERVICES = ["appsync"]

_MARK = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _make_source(appsync, spec: dict) -> dict:
    """CreateDataSource, retried with backoff only while the fresh role is not yet passable."""
    pause = 2.0
    for attempt in range(8):
        try:
            return appsync.create_data_source(**spec)["dataSource"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(pause)
            pause *= 2
    raise AssertionError("role never became usable for CreateDataSource")


def _all_sources(appsync, api_id: str) -> dict:
    """Every ListDataSources entry over one-item pages, keyed by name."""
    found, token = {}, None
    while True:
        kwargs = {"apiId": api_id, "maxResults": 1, **({"nextToken": token} if token else {})}
        page = appsync.list_data_sources(**kwargs)
        for item in page["dataSources"]:
            found[item["name"]] = item
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EventBridge and an IAM-signed HTTP data source read back through GetDataSource with every
    member the create set, metricsConfig included, and each ListDataSources entry equals that read.
    """
    appsync = ctx.client("appsync")
    events = ctx.client("events")
    iam = ctx.client("iam")

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-dsmembers-"),
        authenticationType="AWS_IAM",
        enhancedMetricsConfig={
            "resolverLevelMetricsBehavior": "PER_RESOLVER_METRICS",
            "dataSourceLevelMetricsBehavior": "PER_DATA_SOURCE_METRICS",
            "operationLevelMetricsConfig": "DISABLED",
        },
        tags=_MARK,
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    bus = ctx.unique_name("sim2real-dsmembers-bus-")
    bus_arn = events.create_event_bus(
        Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-dsmembers-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role, "sources"), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="sources",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arn},
                {"Effect": "Allow", "Action": "appsync:GraphQL", "Resource": f"{api['arn']}/*"},
            ],
        }),
    )

    graphql = urllib.parse.urlsplit(api["uris"]["GRAPHQL"])
    own_origin = f"{graphql.scheme}://{graphql.netloc}"
    specs = {
        "busSink": {
            "description": "forwards events to the check's own bus",
            "type": "AMAZON_EVENTBRIDGE",
            "serviceRoleArn": role_arn,
            "eventBridgeConfig": {"eventBusArn": bus_arn},
            "metricsConfig": "ENABLED",
        },
        "selfCall": {
            "description": "signed calls to the API's own endpoint",
            "type": "HTTP",
            "serviceRoleArn": role_arn,
            "httpConfig": {
                "endpoint": own_origin,
                "authorizationConfig": {
                    "authorizationType": "AWS_IAM",
                    "awsIamConfig": {"signingRegion": ctx.region, "signingServiceName": "appsync"},
                },
            },
            "metricsConfig": "DISABLED",
        },
    }
    for name, spec in specs.items():
        _make_source(appsync, {"apiId": api_id, "name": name, **spec})
        ctx.on_cleanup(_teardown(
            lambda n=name: appsync.delete_data_source(apiId=api_id, name=n), "NotFoundException",
        ))

    reads = {}
    for name, spec in specs.items():
        got = appsync.get_data_source(apiId=api_id, name=name)["dataSource"]
        reads[name] = got
        assert got["name"] == name, f"GetDataSource for {name!r} returned name {got.get('name')!r}"
        for member, value in spec.items():
            assert got.get(member) == value, (
                f"{name}.{member}: the create set {value!r}, GetDataSource returned {got.get(member)!r}"
            )
        want_arn = f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/datasources/{name}"
        assert got["dataSourceArn"] == want_arn, (
            f"{name} dataSourceArn has {got['dataSourceArn'].count('/')} slashes; expected "
            f"arn:aws:appsync:<region>:<account>:apis/<api id>/datasources/{name}"
        )

    listed = {}
    for attempt in range(8):
        listed = _all_sources(appsync, api_id)
        if set(specs) <= set(listed):
            break
        time.sleep(min(2 ** attempt, 10))
    assert sorted(listed) == sorted(specs), (
        f"ListDataSources named {sorted(listed)!r}, expected exactly {sorted(specs)!r}"
    )
    for name, got in reads.items():
        item = listed[name]
        differing = sorted(k for k in set(item) | set(got) if item.get(k) != got.get(k))
        assert differing == [], (
            f"{name}: ListDataSources and GetDataSource differ on {differing!r}: "
            f"list={ {k: item.get(k) for k in differing}!r} get={ {k: got.get(k) for k in differing}!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

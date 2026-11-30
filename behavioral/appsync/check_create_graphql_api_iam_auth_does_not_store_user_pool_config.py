"""create-graphql-api-iam-auth-does-not-store-user-pool-config."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-graphql-api-iam-auth-does-not-store-user-pool-config"
GROUP = "graphql-api-auth-config"
SERVICES = ["appsync"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS_IAM GraphQL API given a userPoolConfig whose defaultAction is outside ALLOW and
    DENY is created anyway: the create echoes the config, but the stored API keeps none of it.
    """
    appsync = ctx.client("appsync")
    pool_config = {
        "userPoolId": f"{ctx.region}_EXAMPLE11",
        "awsRegion": ctx.region,
        "defaultAction": "PERMIT",
    }
    name = ctx.unique_name("sim2real-iam-upc-")
    made = appsync.create_graphql_api(
        name=name, authenticationType="AWS_IAM", userPoolConfig=pool_config,
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = made["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    assert made["authenticationType"] == "AWS_IAM", (
        f"CreateGraphqlApi answered authenticationType {made['authenticationType']!r}"
    )
    assert made.get("userPoolConfig") == pool_config, (
        f"CreateGraphqlApi echoed userPoolConfig {made.get('userPoolConfig')!r}"
    )

    stored = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert stored["name"] == name, f"GetGraphqlApi returned the name {stored['name']!r}"
    assert stored["authenticationType"] == "AWS_IAM", (
        f"the stored API has authenticationType {stored['authenticationType']!r}"
    )
    assert "userPoolConfig" not in stored, (
        f"the stored AWS_IAM API kept userPoolConfig {stored['userPoolConfig']!r}"
    )
    assert stored.get("tags", {}).get("sim2real") == CHECK, (
        f"the stored API carries tags {stored.get('tags')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""deploy-data-source-cfn-api-id-change-replaces-old-api-resolver-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-data-source-cfn-api-id-change-replaces-old-api-resolver-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

# REVIEW_IN_PROGRESS is deliberately absent: a stack there has not run yet.
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_SOURCE = "Relay"
_SDL = "schema { query: Query }\ntype Query { ping: String }\n"
_JS = (
    "export function request(ctx) { return { payload: 'pong' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)


def _settle(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's status once it stops changing."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(4)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete settled at {status!r}")


def _drop_resolver(appsync, api_id: str) -> None:
    try:
        appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="ping")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _template(prefix: str, owner: str) -> str:
    resources: dict = {}
    for logical in ("First", "Second"):
        resources[logical] = {
            "Type": "AWS::AppSync::GraphQLApi",
            "Properties": {
                "Name": f"{prefix}-{logical.lower()}",
                "AuthenticationType": "AWS_IAM",
                "Tags": [{"Key": "sim2real", "Value": prefix}],
            },
        }
        resources[f"{logical}Schema"] = {
            "Type": "AWS::AppSync::GraphQLSchema",
            "Properties": {"ApiId": {"Fn::GetAtt": [logical, "ApiId"]}, "Definition": _SDL},
        }
    resources["Source"] = {
        "Type": "AWS::AppSync::DataSource",
        "Properties": {
            "ApiId": {"Fn::GetAtt": [owner, "ApiId"]},
            "Name": _SOURCE,
            "Type": "NONE",
            "Description": "sim2real-xsvc local data source",
        },
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "FirstId": {"Value": {"Fn::GetAtt": ["First", "ApiId"]}},
            "SecondId": {"Value": {"Fn::GetAtt": ["Second", "ApiId"]}},
            "SourceArn": {"Value": {"Fn::GetAtt": ["Source", "DataSourceArn"]}},
        },
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}


def _resolver_on(appsync, api_id: str) -> dict:
    return appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ping", dataSourceName=_SOURCE,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_JS,
    )["resolver"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """ApiId of an AWS::AppSync::DataSource is create-only: retargeting it replaces the data source,
    so the old API no longer has it and a resolver there naming it is refused, while the new API serves one.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack = ctx.unique_name("sim2real-xsvc-dsmove-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(stack, "First"),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack settled at {status!r}, expected CREATE_COMPLETE"
    before = _outputs(cfn, stack_id)
    first, second = before["FirstId"], before["SecondId"]
    held = appsync.get_data_source(apiId=first, name=_SOURCE)["dataSource"]
    assert held["dataSourceArn"] == before["SourceArn"], "the first API's data source ARN differs from GetAtt"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(stack, "Second"))
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"the ApiId update settled at {status!r}, expected UPDATE_COMPLETE"
    after = _outputs(cfn, stack_id)
    assert (after["FirstId"], after["SecondId"]) == (first, second), "an API changed identity"
    assert after["SourceArn"] != before["SourceArn"], "the data source ARN survived a create-only change"
    assert after["SourceArn"].endswith(f"apis/{second}/datasources/{_SOURCE}"), (
        "the new data source ARN is not under the second API"
    )
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Source")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == after["SourceArn"], (
        "the data source's physical id is not its new ARN"
    )
    moved = appsync.get_data_source(apiId=second, name=_SOURCE)["dataSource"]
    assert (moved["dataSourceArn"], moved["type"]) == (after["SourceArn"], "NONE"), (
        f"the second API's data source reads {moved['type']!r} at a different ARN"
    )

    try:
        gone = appsync.get_data_source(apiId=first, name=_SOURCE)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NotFoundException", f"Data source {_SOURCE} not found"), (
            f"reading the replaced data source answered {err['Code']!r}: {err['Message']!r}"
        )
    else:
        raise AssertionError(f"the first API still holds the data source: {gone['dataSource']!r}")

    try:
        stray = _resolver_on(appsync, first)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NotFoundException", f"No data source found named {_SOURCE}"), (
            f"a resolver on the first API naming the replaced source answered "
            f"{err['Code']!r}: {err['Message']!r}"
        )
    else:
        ctx.on_cleanup(lambda: _drop_resolver(appsync, first))
        raise AssertionError(f"the first API accepted a resolver on a source it lost: {stray!r}")

    resolver = _resolver_on(appsync, second)
    ctx.on_cleanup(lambda: _drop_resolver(appsync, second))
    read = appsync.get_resolver(apiId=second, typeName="Query", fieldName="ping")["resolver"]
    assert (read["dataSourceName"], read["resolverArn"]) == (_SOURCE, resolver["resolverArn"]), (
        f"the second API's resolver reads data source {read['dataSourceName']!r}"
    )
    try:
        appsync.get_resolver(apiId=first, typeName="Query", fieldName="ping")
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NotFoundException", "No resolver found."), (
            f"reading the refused resolver answered {err['Code']!r}: {err['Message']!r}"
        )
    else:
        raise AssertionError("the refused resolver exists on the first API")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

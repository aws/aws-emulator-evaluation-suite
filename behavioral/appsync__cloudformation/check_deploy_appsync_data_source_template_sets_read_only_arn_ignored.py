"""deploy-appsync-data-source-template-sets-read-only-arn-ignored."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appsync-data-source-template-sets-read-only-arn-ignored"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
#: Bounds a hung stack poll only; a transition here finishes in about a minute.
_STACK_CAP_S = 600.0
_POLL_S = 2.0
_SOURCE = "localsource"
_FORGED_NAME = "forgedsource"
_SDL = "type Query {\n  status: String\n}\n"


def _forged_arn(ctx, api_id: str) -> str:
    """A well-formed data source ARN under the stack's API that names no real source."""
    return f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/datasources/{_FORGED_NAME}"


def _body(api_name: str, description: str, arn_value: str | None) -> str:
    source = {
        "ApiId": {"Fn::GetAtt": ["Graph", "ApiId"]},
        "Name": _SOURCE,
        "Type": "NONE",
        "Description": description,
    }
    if arn_value is not None:
        source["DataSourceArn"] = arn_value
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Graph": {
                    "Type": "AWS::AppSync::GraphQLApi",
                    "Properties": {"Name": api_name, "AuthenticationType": "AWS_IAM", "Tags": _TAGS},
                },
                "Types": {
                    "Type": "AWS::AppSync::GraphQLSchema",
                    "Properties": {"ApiId": {"Fn::GetAtt": ["Graph", "ApiId"]}, "Definition": _SDL},
                },
                "Local": {"Type": "AWS::AppSync::DataSource", "DependsOn": "Types", "Properties": source},
            },
            "Outputs": {
                "GraphId": {"Value": {"Fn::GetAtt": ["Graph", "ApiId"]}},
                "SourceArn": {"Value": {"Fn::GetAtt": ["Local", "DataSourceArn"]}},
                "SourceName": {"Value": {"Fn::GetAtt": ["Local", "Name"]}},
            },
        }
    )


def _settle(ctx, cfn, stack_id: str) -> dict:
    """The stack once no operation is in progress on it."""
    deadline = time.monotonic() + min(_STACK_CAP_S, max(ctx.time_left() - 60, 30))
    while True:
        current = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not current["StackStatus"].endswith("_IN_PROGRESS"):
            return current
        if time.monotonic() > deadline:
            raise AssertionError(f"stack poll capped while {current['StackStatus']!r}")
        time.sleep(_POLL_S)


def _failures(cfn, stack_id: str) -> set:
    """(logical id, status) of every failed resource event of the stack."""
    seen = set()
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        seen.update(
            (ev["LogicalResourceId"], ev["ResourceStatus"])
            for ev in page["StackEvents"]
            if ev["ResourceStatus"].endswith("_FAILED")
        )
    return seen


def _source_names(appsync, api_id: str) -> list:
    names = []
    for page in appsync.get_paginator("list_data_sources").paginate(apiId=api_id):
        names.extend(ds["name"] for ds in page["dataSources"])
    return sorted(names)


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        return
    final = _settle(ctx, cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final['StackStatus']!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A template value for the read-only DataSourceArn is not taken.

    The update applies its Description, GetAtt and GetDataSource keep the ARN AppSync minted, and
    no data source exists under the name the template's ARN carries.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-datasource.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-rods-")
    stack_name = ctx.unique_name("sim2real-xsvc-rods-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(api_name, "before", None), Tags=_TAGS
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    created = _settle(ctx, cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create finished as {created['StackStatus']!r}, failures {sorted(_failures(cfn, stack_id))!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}
    api_id = outs["GraphId"]
    assert outs["SourceName"] == _SOURCE, f"GetAtt Name was {outs['SourceName']!r}, want {_SOURCE!r}"
    live = appsync.get_data_source(apiId=api_id, name=_SOURCE)["dataSource"]
    assert outs["SourceArn"] == live["dataSourceArn"], "GetAtt DataSourceArn differs from GetDataSource"
    assert live["dataSourceArn"] == (
        f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/datasources/{_SOURCE}"
    ), "GetDataSource ARN is not the API's datasources/<name> ARN"
    assert (live["type"], live.get("description")) == ("NONE", "before"), (
        f"GetDataSource after create: {(live['type'], live.get('description'))!r}"
    )

    # A template that names its own DataSourceArn: the update applies, the name is not taken.
    forged = _forged_arn(ctx, api_id)
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(api_name, "after", forged))
    updated = _settle(ctx, cfn, stack_id)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"update naming DataSourceArn finished as {updated['StackStatus']!r}, "
        f"failures {sorted(_failures(cfn, stack_id))!r}"
    )
    after = appsync.get_data_source(apiId=api_id, name=_SOURCE)["dataSource"]
    assert after.get("description") == "after", (
        f"the update's Description was not applied: {after.get('description')!r}"
    )
    assert after["dataSourceArn"] == live["dataSourceArn"], (
        "GetDataSource ARN changed after the template named a DataSourceArn"
    )
    final = {o["OutputKey"]: o["OutputValue"] for o in updated["Outputs"]}
    assert final["SourceArn"] == live["dataSourceArn"], (
        f"GetAtt DataSourceArn is the template's value: {final['SourceArn'] == forged!r}; "
        "want the ARN AppSync minted"
    )
    names = _source_names(appsync, api_id)
    assert names == [_SOURCE], f"ListDataSources after the update: {names!r}, want [{_SOURCE!r}]"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

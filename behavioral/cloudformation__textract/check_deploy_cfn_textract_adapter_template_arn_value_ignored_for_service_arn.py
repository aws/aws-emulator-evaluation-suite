"""deploy-cfn-textract-adapter-template-arn-value-ignored-for-service-arn."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-textract-adapter-template-arn-value-ignored-for-service-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "textract"]

_WAIT_S = 600.0
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _template(name: str, arn: str) -> str:
    """One QUERIES adapter whose read-only Arn property is written as ``arn``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Reader": {
                "Type": "AWS::Textract::Adapter",
                "Properties": {
                    "AdapterName": name,
                    "Arn": arn,
                    "FeatureTypes": ["QUERIES"],
                    "AutoUpdate": "DISABLED",
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
        "Outputs": {
            "ServiceArn": {"Value": {"Fn::GetAtt": ["Reader", "Arn"]}},
            "ServiceId": {"Value": {"Fn::GetAtt": ["Reader", "AdapterId"]}},
        },
    })


def _settle(cf, stack_id: str) -> dict:
    """DescribeStacks for ``stack_id`` once its status is terminal."""
    stop_at = time.monotonic() + _WAIT_S
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _SETTLED:
            return stack
        if time.monotonic() > stop_at:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_WAIT_S:.0f}s")
        time.sleep(2.0)


def _drop(cf, stack_id: str) -> None:
    """Delete the stack, then wait for DELETE_COMPLETE; any other end raises."""
    try:
        cf.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return  # the stack id no longer resolves: nothing left to delete
        raise
    last = _settle(cf, stack_id)
    if last["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {last['StackStatus']!r}")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _delete_adapters_named(tx, name: str) -> None:
    """Delete each adapter called ``name``; stack deletion leaves one whose template wrote Arn."""
    for adapter_id in _named(tx, name):
        try:
            tx.delete_adapter(AdapterId=adapter_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _named(tx, name: str) -> list[str]:
    pages = tx.get_paginator("list_adapters").paginate()
    return sorted(
        a["AdapterId"] for page in pages for a in page["Adapters"] if a["AdapterName"] == name
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Arn on AWS::Textract::Adapter is read-only: a value the template writes there is ignored,
    and GetAtt Arn and the physical id name the adapter Textract created, not the written ARN.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-textract-adapter.html
    """
    cf = ctx.client("cloudformation")
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-xsvc-roarn-")
    # A well-formed adapter ARN in this account that no adapter owns.
    written_arn = f"arn:aws:textract:{ctx.region}:{ctx.account}:/adapters/0123456789ab"

    # Registered first so it runs after the stack delete, which does not remove this adapter.
    ctx.on_cleanup(lambda n=name: _delete_adapters_named(tx, n))
    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-roarn-stack-"),
        TemplateBody=_template(name, written_arn),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop(cf, sid))
    stack = _settle(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the template writing Arn ended {stack['StackStatus']!r}"
    )
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    adapter_id = out["ServiceId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{12,1011}", adapter_id), f"AdapterId shape: {adapter_id!r}"
    assert adapter_id != "0123456789ab", "the adapter took the id of the ARN the template wrote"
    service_arn = f"arn:aws:textract:{ctx.region}:{ctx.account}:/adapters/{adapter_id}"
    assert out["ServiceArn"] == service_arn, (
        f"GetAtt Arn reads {out['ServiceArn']!r}, expected the ARN of adapter {adapter_id!r}"
    )
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Reader")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == service_arn, (
        "the adapter's physical id is "
        f"{physical['StackResourceDetail']['PhysicalResourceId']!r}, expected its service ARN"
    )

    adapter = tx.get_adapter(AdapterId=adapter_id)
    assert (adapter["AdapterName"], adapter["FeatureTypes"]) == (name, ["QUERIES"]), (
        f"GetAdapter reads {adapter!r}"
    )
    assert _named(tx, name) == [adapter_id], "ListAdapters does not hold exactly the new adapter"
    tags_read = tx.list_tags_for_resource(ResourceARN=out["ServiceArn"])["Tags"]
    assert tags_read == {"sim2real": CHECK}, f"tags read through GetAtt Arn: {tags_read!r}"
    unowned = _refusal(lambda: tx.list_tags_for_resource(ResourceARN=written_arn))
    assert unowned == ("ResourceNotFoundException", "Adapter Id not found"), (
        f"ListTagsForResource on the ARN the template wrote answered {unowned!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

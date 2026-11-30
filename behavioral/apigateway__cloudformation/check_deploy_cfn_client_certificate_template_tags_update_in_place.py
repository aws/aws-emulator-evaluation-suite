"""deploy-cfn-client-certificate-template-tags-update-in-place."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-client-certificate-template-tags-update-in-place"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

#: Bounds on each poll; a hung stack or change set fails with its last status.
_STACK_WAIT_S = 600.0
_CHANGE_SET_WAIT_S = 180.0
_POLL_S = 3.0


def _tagged_cert_template(resource_tags: dict) -> str:
    """One client certificate carrying *resource_tags* through its Tags property."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Cert": {
                "Type": "AWS::ApiGateway::ClientCertificate",
                "Properties": {
                    "Description": "client certificate with template tags",
                    "Tags": [{"Key": k, "Value": v} for k, v in sorted(resource_tags.items())],
                },
            },
        },
    })


def _customer_tags(apigw, arn: str) -> dict:
    """GetTags of *arn* without the aws: keys CloudFormation adds."""
    return {k: v for k, v in apigw.get_tags(resourceArn=arn)["tags"].items()
            if not k.startswith("aws:")}


def _settled_status(cfn, stack_id: str) -> str:
    """Poll DescribeStacks until the stack's status is no longer an *_IN_PROGRESS one."""
    deadline = time.monotonic() + _STACK_WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_WAIT_S:.0f}s")
        time.sleep(_POLL_S)


def _failed_events(cfn, stack_id: str) -> list:
    """(logical id, status) of every *_FAILED stack event, to name what broke."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [(e["LogicalResourceId"], e["ResourceStatus"])
            for page in pages for e in page["StackEvents"]
            if e["ResourceStatus"].endswith("_FAILED")]


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled_status(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}: {_failed_events(cfn, stack_id)!r}")


def _discard_change_set(cfn, cs_id: str) -> None:
    """Delete a change set never executed; an executed one is removed with its stack."""
    try:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ChangeSetNotFound":
            return
        raise
    if cs["ExecutionStatus"] != "EXECUTE_COMPLETE":
        cfn.delete_change_set(ChangeSetName=cs_id)


def _physical_id(cfn, stack_id: str, logical_id: str) -> str:
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=logical_id
    )["StackResourceDetail"]["PhysicalResourceId"]


def _planned_change(ctx, cfn, stack_id: str, body: str, logical_id: str) -> dict:
    """Create an UPDATE change set, wait until it is ready, execute it; the plan for one resource."""
    name = ctx.unique_name("sim2real-xsvc-cs-")
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=name, TemplateBody=body, ChangeSetType="UPDATE"
    )["Id"]
    ctx.on_cleanup(lambda: _discard_change_set(cfn, cs_id))
    deadline = time.monotonic() + _CHANGE_SET_WAIT_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_CHANGE_SET_WAIT_S}s")
        time.sleep(_POLL_S)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"change set ended {cs['Status']!r}: {cs.get('StatusReason')!r}"
    )
    plans = [c["ResourceChange"] for c in cs["Changes"]
             if c["ResourceChange"]["LogicalResourceId"] == logical_id]
    assert len(plans) == 1, f"change set plans {len(plans)} changes to {logical_id}: {cs['Changes']!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settled_status(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {_failed_events(cfn, stack_id)!r}"
    )
    return plans[0]


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the call; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")



@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Template Tags on a CloudFormation client certificate reach API Gateway's tag store.

    Changing them plans no replacement: the same certificate drops the removed key and gains the
    added one, beside the stack-level tag CloudFormation propagates.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-certtag-")
    before = {"team": "alpha", "tier": "gold"}
    after = {"tier": "silver", "owner": "Example Corp"}

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_tagged_cert_template(before),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settled_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failed_events(cfn, stack_id)!r}"

    cert_id = _physical_id(cfn, stack_id, "Cert")
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:apigateway:{ctx.region}::/clientcertificates/{cert_id}"
    want = {**before, "sim2real": stack_name}
    got = _customer_tags(apigw, arn)
    assert got == want, f"GetTags after create: {got!r}, expected {want!r}"
    embedded = apigw.get_client_certificate(clientCertificateId=cert_id).get("tags", {})
    got = {k: v for k, v in embedded.items() if not k.startswith("aws:")}
    assert got == want, f"GetClientCertificate tags after create: {got!r}, expected {want!r}"

    plan = _planned_change(ctx, cfn, stack_id, _tagged_cert_template(after), "Cert")
    got = (plan["Action"], plan["Replacement"],
           sorted({(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                   for d in plan["Details"]}))
    want_plan = ("Modify", "False", [("Tags", "Never")])
    assert got == want_plan, f"planned change to the certificate: {got!r}, expected {want_plan!r}"

    assert _physical_id(cfn, stack_id, "Cert") == cert_id, "a tag update must keep the certificate"
    want = {**after, "sim2real": stack_name}
    got = _customer_tags(apigw, arn)
    assert got == want, f"GetTags after the update: {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

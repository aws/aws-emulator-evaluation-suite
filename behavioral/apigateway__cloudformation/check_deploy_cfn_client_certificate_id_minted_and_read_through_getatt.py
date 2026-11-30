"""deploy-cfn-client-certificate-id-minted-and-read-through-getatt."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-client-certificate-id-minted-and-read-through-getatt"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

#: Bounds on each poll; a hung stack or change set fails with its last status.
_STACK_WAIT_S = 600.0
_CHANGE_SET_WAIT_S = 180.0
_POLL_S = 3.0


def _cert_template(description: str) -> str:
    """One client certificate whose id is exported both by Ref and by Fn::GetAtt."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Cert": {
                "Type": "AWS::ApiGateway::ClientCertificate",
                "Properties": {"Description": description},
            },
        },
        "Outputs": {
            "ByRef": {"Value": {"Ref": "Cert"}},
            "ByAttribute": {"Value": {"Fn::GetAtt": ["Cert", "ClientCertificateId"]}},
        },
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _ids_described(apigw, description: str) -> list:
    """Ids of every listed client certificate carrying *description*, all pages read."""
    pages = apigw.get_paginator("get_client_certificates").paginate()
    return [c["clientCertificateId"] for page in pages for c in page["items"]
            if c.get("description") == description]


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



@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation client certificate's id is minted by API Gateway and read via Fn::GetAtt.

    GetAtt ClientCertificateId equals Ref and the listed id, survives an in-place Description
    update, and answers NotFoundException once the stack is deleted.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-certid-")
    first = ctx.unique_name("sim2real-xsvc-certid-one-")
    second = ctx.unique_name("sim2real-xsvc-certid-two-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_cert_template(first),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settled_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failed_events(cfn, stack_id)!r}"

    out = _outputs(cfn, stack_id)
    cert_id = _physical_id(cfn, stack_id, "Cert")
    assert (out["ByRef"], out["ByAttribute"]) == (cert_id, cert_id), (
        "Ref and GetAtt ClientCertificateId must both be the physical id; they differ: "
        f"{(out['ByRef'] == cert_id, out['ByAttribute'] == cert_id)!r}"
    )
    assert _ids_described(apigw, first) == [cert_id], (
        f"API Gateway lists {len(_ids_described(apigw, first))} certificate(s) for the description,"
        " expected exactly the stack's one"
    )

    plan = _planned_change(ctx, cfn, stack_id, _cert_template(second), "Cert")
    got = (plan["Action"], plan["Replacement"],
           sorted({(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                   for d in plan["Details"]}))
    want_plan = ("Modify", "False", [("Description", "Never")])
    assert got == want_plan, f"planned change to the certificate: {got!r}, expected {want_plan!r}"

    out = _outputs(cfn, stack_id)
    assert (out["ByAttribute"], _physical_id(cfn, stack_id, "Cert")) == (cert_id, cert_id), (
        "an in-place update must keep the minted id behind GetAtt and the physical id"
    )
    cert = apigw.get_client_certificate(clientCertificateId=cert_id)
    assert (cert["clientCertificateId"], cert.get("description")) == (cert_id, second), (
        f"GetClientCertificate after the update reads description {cert.get('description')!r}"
    )

    _remove_stack(cfn, stack_id)
    got = _refusal(lambda: apigw.get_client_certificate(clientCertificateId=cert_id))
    want = ("NotFoundException", "Invalid client certificate id specified")
    assert got == want, f"the deleted stack's certificate answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

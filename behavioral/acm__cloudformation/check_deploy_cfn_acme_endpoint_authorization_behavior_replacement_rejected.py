"""deploy-cfn-acme-endpoint-authorization-behavior-replacement-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-endpoint-authorization-behavior-replacement-rejected"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

ENDPOINT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:acme-endpoint/[a-zA-Z0-9-]+$")
CHANGE_SET_ARN = re.compile(r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:[0-9]{12}:changeSet/.+$")
SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
# Outside the AcmeAuthorizationBehavior enum, whose only member is PRE_APPROVED.
UNKNOWN_BEHAVIOR = "MANUAL_REVIEW"
EXPECTED_MESSAGE = (
    f"1 validation error detected: Value '{UNKNOWN_BEHAVIOR}' at 'authorizationBehavior' failed to "
    "satisfy constraint: Member must satisfy enum value set: [PRE_APPROVED]"
)
# A handler failure reason: the service's message, the call it came from, the handler's error code.
HANDLER_REASON = re.compile(
    r'returned message: "(?P<message>.*) \(Service: [^;]+; Operation: (?P<operation>\w+); '
    r'Status Code: (?P<status>\d+); Error Code: (?P<error>\w+); Request ID: [0-9a-f-]+\)" '
    r'\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>\w+)\)$')


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 120.0))


def _until(read, ready, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _template(behavior: str, contact: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Endpoint": {
                "Type": "AWS::CertificateManager::AcmeEndpoint",
                "Properties": {
                    "AuthorizationBehavior": behavior,
                    "Contact": contact,
                    "CertificateAuthority": {"PublicCertificateAuthority": {}},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
        },
    })


def _status(cfn, stack_name: str, token: str, budget_s: float) -> str:
    """The terminal status of the operation started with ``token``; an earlier one never answers."""
    def own_terminal():
        events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
        return next((e["ResourceStatus"] for e in events
                     if e["LogicalResourceId"] == stack_name
                     and e.get("ClientRequestToken") == token
                     and e["ResourceStatus"] in SETTLED), None)
    status = _until(own_terminal, bool, budget_s, "this operation's terminal stack event")
    _until(lambda: cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"],
           lambda s: s == status, 60, f"stack status {status}")
    return status


def _delete_stack(cfn, stack_name: str) -> None:
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended in {status!r}")
        time.sleep(2)


def _physical_id(cfn, stack_name: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack_name, LogicalResourceId="Endpoint")
    return detail["StackResourceDetail"]["PhysicalResourceId"]


def _planned_change(ctx, cfn, stack_name: str, body: str) -> tuple:
    """Create a change set for ``body``; return its ARN and its single resource change."""
    arn = cfn.create_change_set(StackName=stack_name, TemplateBody=body,
                                ChangeSetName=ctx.unique_name("sim2real-ep-cs-"),
                                ChangeSetType="UPDATE")["Id"]
    assert CHANGE_SET_ARN.match(arn), f"CreateChangeSet returned an id of unexpected shape: {arn!r}"
    described = _until(lambda: cfn.describe_change_set(ChangeSetName=arn),
                       lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"),
                       _budget(ctx, 120), "a settled change set")
    assert (described["Status"], described["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set settled as Status={described['Status']!r} "
        f"ExecutionStatus={described['ExecutionStatus']!r}"
    )
    changes = [c["ResourceChange"] for c in described["Changes"]]
    assert [c["LogicalResourceId"] for c in changes] == ["Endpoint"], (
        f"change set should touch only the endpoint, got {changes!r}"
    )
    return arn, changes[0]


def _run_change_set(ctx, cfn, stack_name: str, arn: str) -> tuple:
    token = str(uuid.uuid4())
    cfn.execute_change_set(ChangeSetName=arn, ClientRequestToken=token)
    status = _status(cfn, stack_name, token, _budget(ctx, 420))
    events, kwargs = [], {"StackName": stack_name}
    while True:
        page = cfn.describe_stack_events(**kwargs)
        events += [e for e in page["StackEvents"] if e.get("ClientRequestToken") == token]
        if not page.get("NextToken"):
            return status, events
        kwargs["NextToken"] = page["NextToken"]


def _create_refusal(ctx, acm) -> tuple:
    """(code, message) of a direct CreateAcmeEndpoint with the out-of-enum value; success raises."""
    try:
        arn = acm.create_acme_endpoint(
            AuthorizationBehavior=UNKNOWN_BEHAVIOR, Contact="REQUIRED",
            CertificateAuthority={"PublicCertificateAuthority": {}},
            IdempotencyToken=str(uuid.uuid4()), Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AcmeEndpointArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=arn))
    raise AssertionError(f"CreateAcmeEndpoint accepted AuthorizationBehavior {UNKNOWN_BEHAVIOR}")


def _endpoints(acm) -> list:
    found, kwargs = [], {}
    while True:
        page = acm.list_acme_endpoints(**kwargs)
        found += page["AcmeEndpoints"]
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _property_targets(change: dict) -> dict:
    return {d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
            for d in change["Details"] if d["Target"]["Attribute"] == "Properties"}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Changing an AcmeEndpoint's create-only AuthorizationBehavior is planned as a replacement; a
    value CreateAcmeEndpoint refuses fails that replacement with the same refusal, rolls the stack
    back and leaves the original endpoint as it was.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-acmeendpoint.html
    """
    cfn = ctx.client("cloudformation")
    acm = ctx.client("acm")

    stack_name = ctx.unique_name("sim2real-xsvc-ep-stack-")
    token = str(uuid.uuid4())
    cfn.create_stack(StackName=stack_name, TemplateBody=_template("PRE_APPROVED", "NOT_REQUIRED"),
                     Tags=[{"Key": "sim2real", "Value": CHECK}], ClientRequestToken=token)
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_name))
    status = _status(cfn, stack_name, token, _budget(ctx, 420))
    assert status == "CREATE_COMPLETE", f"stack create ended in {status!r}"
    endpoint = _physical_id(cfn, stack_name)
    assert ENDPOINT_ARN.match(endpoint), f"endpoint physical id has unexpected shape: {endpoint!r}"

    # Legal neighbour: Contact is mutable, so the plan modifies in place and the ARN holds.
    arn, change = _planned_change(ctx, cfn, stack_name, _template("PRE_APPROVED", "REQUIRED"))
    assert (change["Action"], change["Replacement"]) == ("Modify", "False"), (
        f"a Contact change was planned as Action={change['Action']!r} "
        f"Replacement={change['Replacement']!r}"
    )
    assert _property_targets(change) == {"Contact": "Never"}, (
        f"a Contact change planned these property targets: {_property_targets(change)!r}"
    )
    status, _ = _run_change_set(ctx, cfn, stack_name, arn)
    assert status == "UPDATE_COMPLETE", f"the Contact change set ended in {status!r}"
    assert _physical_id(cfn, stack_name) == endpoint, "a Contact change replaced the endpoint"
    live = acm.describe_acme_endpoint(AcmeEndpointArn=endpoint)["AcmeEndpoint"]
    assert (live["Status"], live["Contact"]) == ("ACTIVE", "REQUIRED"), (
        f"after the in-place change the endpoint reads Status={live['Status']!r} "
        f"Contact={live['Contact']!r}"
    )

    # A direct create with the out-of-enum value is refused, and no such endpoint exists after.
    refused = _create_refusal(ctx, acm)
    assert refused == ("ValidationException", EXPECTED_MESSAGE), (
        f"CreateAcmeEndpoint with AuthorizationBehavior {UNKNOWN_BEHAVIOR} answered {refused!r}"
    )
    stray = [e for e in _endpoints(acm) if e.get("AuthorizationBehavior") == UNKNOWN_BEHAVIOR]
    assert not stray, f"a refused create left {len(stray)} endpoint(s) with the refused value"

    # The one break: AuthorizationBehavior is create-only, and this value is outside its enum.
    arn, change = _planned_change(ctx, cfn, stack_name, _template(UNKNOWN_BEHAVIOR, "REQUIRED"))
    assert (change["Action"], change["Replacement"]) == ("Modify", "True"), (
        f"an AuthorizationBehavior change was planned as Action={change['Action']!r} "
        f"Replacement={change['Replacement']!r}"
    )
    assert _property_targets(change) == {"AuthorizationBehavior": "Always"}, (
        f"an AuthorizationBehavior change planned these targets: {_property_targets(change)!r}"
    )
    status, events = _run_change_set(ctx, cfn, stack_name, arn)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the refused replacement should roll the stack back, got {status!r}"
    )
    mine = [e for e in events if e["LogicalResourceId"] == "Endpoint"]
    failed = [e for e in mine if e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(failed) == 1, (
        f"the endpoint should fail its update once: {[e['ResourceStatus'] for e in mine]!r}"
    )
    # The stack failed on the same refusal CreateAcmeEndpoint returns to a direct caller.
    reason = failed[0].get("ResourceStatusReason") or ""
    handler = HANDLER_REASON.search(reason)
    assert handler, "the endpoint's UPDATE_FAILED reason carries no handler message and error code"
    got = handler.group("operation", "status", "error", "message", "code")
    assert got == ("CreateAcmeEndpoint", "400", refused[0], refused[1], "InvalidRequest"), (
        f"the replacement failed for another reason: (operation, status, error, message, "
        f"handler code) = {got!r}"
    )
    deleted = [e for e in mine if e["ResourceStatus"].startswith("DELETE")
               and e.get("PhysicalResourceId") == endpoint]
    assert not deleted, (
        "the rollback must not delete the original endpoint; saw "
        f"{[e['ResourceStatus'] for e in deleted]!r}"
    )

    # The original endpoint is untouched: same physical id, same settings, still serving.
    assert _physical_id(cfn, stack_name) == endpoint, "the rollback left a different endpoint"
    kept = acm.describe_acme_endpoint(AcmeEndpointArn=endpoint)["AcmeEndpoint"]
    assert (kept["Status"], kept["AuthorizationBehavior"], kept["Contact"]) == (
        "ACTIVE", "PRE_APPROVED", "REQUIRED"
    ), (
        f"after the rollback the endpoint reads Status={kept['Status']!r} "
        f"AuthorizationBehavior={kept['AuthorizationBehavior']!r} Contact={kept['Contact']!r}"
    )
    assert kept["EndpointUrl"] == live["EndpointUrl"], "the rollback changed the endpoint URL"

    # Restored: the stack accepts a legal update again on the same endpoint.
    arn, change = _planned_change(ctx, cfn, stack_name, _template("PRE_APPROVED", "NOT_REQUIRED"))
    status, _ = _run_change_set(ctx, cfn, stack_name, arn)
    assert status == "UPDATE_COMPLETE", f"the restoring change set ended in {status!r}"
    restored = acm.describe_acme_endpoint(AcmeEndpointArn=endpoint)["AcmeEndpoint"]
    assert restored["Contact"] == "NOT_REQUIRED", f"restored Contact {restored['Contact']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

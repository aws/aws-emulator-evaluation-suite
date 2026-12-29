"""get-profile-object-block-without-profile-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-profile-object-block-without-profile-id-rejected"
GROUP = "flow-validation"
SERVICES = ["connect", "customer-profiles"]

_GONE = ("ResourceNotFoundException",)
_HEX32 = r"[0-9a-f]{32}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ORDER_TYPE = "sim2real_purchase"
_BUYER = "purchaser@example.com"


def _teardown(undo, *not_found):
    """A cleanup that treats only ``not_found`` codes as already gone and raises on the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """The ClientError ``fn`` raises; an accepted request fails the check with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, expected a refusal: {got!r}")


def _settle_instance(connect, iid, budget_s):
    """Read the instance until it is no longer being created; return the status it settled in."""
    stop = time.monotonic() + budget_s
    while True:
        state = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if state != "CREATION_IN_PROGRESS":
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _drop_instance(connect, iid, budget_s=300.0):
    """DeleteInstance, then read until DescribeInstance no longer finds it."""
    connect.delete_instance(InstanceId=iid)
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")


def _purge_flow_logs(logs, group, budget_s=120.0):
    """Delete the instance's flow log group until three consecutive reads find it absent."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in _GONE:
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"flow log group {group} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _flow_names(connect, iid):
    """Every contact flow name on the instance, all pages."""
    names = set()
    for page in connect.get_paginator("list_contact_flows").paginate(
        InstanceId=iid, ContactFlowTypes=["CONTACT_FLOW"]
    ):
        names.update(f["Name"] for f in page["ContactFlowSummaryList"])
    return names


def _task_attributes(connect, iid, cid, budget_s=90.0):
    """Contact attributes of ``cid`` once the flow has written its ``outcome`` attribute."""
    stop = time.monotonic() + budget_s
    while True:
        got = connect.get_contact_attributes(InstanceId=iid, InitialContactId=cid)["Attributes"]
        if "outcome" in got:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"flow wrote no outcome within {budget_s:.0f}s; attributes {got!r}")
        time.sleep(2)


def _record(ident, values):
    """An UpdateContactAttributes action that ends the flow."""
    return {
        "Identifier": ident,
        "Type": "UpdateContactAttributes",
        "Parameters": {"Attributes": values, "TargetContact": "Current"},
        "Transitions": {"NextAction": "finish", "Errors": [{"NextAction": "finish", "ErrorType": "NoMatchingError"}]},
    }


def _lookup_flow(request_data):
    """A flow whose first block reads the latest purchase object, branching on each documented error."""
    return json.dumps({
        "Version": "2019-10-30",
        "StartAction": "lookup",
        "Actions": [
            {
                "Identifier": "lookup",
                "Type": "GetCustomerProfileObject",
                "Parameters": {
                    "ProfileRequestData": request_data,
                    "ProfileResponseData": ["ObjectAttributes.sku", "ObjectAttributes.purchaseId"],
                },
                "Transitions": {
                    "NextAction": "found",
                    "Errors": [
                        {"NextAction": "failed", "ErrorType": "NoMatchingError"},
                        {"NextAction": "nothing", "ErrorType": "NoneFoundError"},
                    ],
                },
            },
            _record("found", {
                "outcome": "found",
                "sku": "$.Customer.ObjectAttributes.sku",
                "purchase": "$.Customer.ObjectAttributes.purchaseId",
            }),
            _record("failed", {"outcome": "error"}),
            _record("nothing", {"outcome": "none"}),
            {"Identifier": "finish", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    })


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateContactFlow refuses a GetCustomerProfileObject block without a ProfileId, naming that path;
    the same block with a ProfileId is saved, and a task through it reads the object Customer Profiles holds.

    Reference: https://docs.aws.amazon.com/connect/latest/devguide/interactions-getcustomerprofileobject.html
    """
    connect = ctx.client("connect")
    profiles = ctx.client("customer-profiles")
    logs = ctx.client("logs")
    label = {"sim2real": CHECK}
    alias = ctx.unique_name("sim2real-xsvc-gpo-").lower()[:40]

    ctx.on_cleanup(lambda: _purge_flow_logs(logs, f"/aws/connect/{alias}"))
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=alias,
        InboundCallsEnabled=True, OutboundCallsEnabled=False, Tags=label,
    )
    iid = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, iid), *_GONE))
    assert re.fullmatch(_UUID, iid), f"CreateInstance Id {iid!r} is not a UUID"
    instance_arn = made["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{iid}", instance_arn
    ), f"CreateInstance Arn {instance_arn!r} is not this instance's ARN"
    settled = _settle_instance(connect, iid, 600.0)
    assert settled == "ACTIVE", f"instance settled in {settled!r}, expected 'ACTIVE'"

    # The Connect service-linked role reaches Customer Profiles domains named amazon-connect-*.
    domain = ctx.unique_name("amazon-connect-sim2real-gpo-")
    profiles.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags=label)
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=domain), *_GONE))
    linked = profiles.put_integration(DomainName=domain, Uri=instance_arn, ObjectTypeName="CTR")
    ctx.on_cleanup(_teardown(
        lambda: profiles.delete_integration(DomainName=domain, Uri=instance_arn), *_GONE
    ))
    assert linked["Uri"] == instance_arn, f"PutIntegration Uri {linked['Uri']!r} is not the instance ARN"

    profiles.put_profile_object_type(
        DomainName=domain, ObjectTypeName=_ORDER_TYPE, Description="purchases by email",
        AllowProfileCreation=False,
        Fields={
            "email": {"Source": "_source.email", "Target": "_profile.EmailAddress", "ContentType": "EMAIL_ADDRESS"},
            "purchaseId": {"Source": "_source.purchaseId", "ContentType": "STRING"},
            "sku": {"Source": "_source.sku", "ContentType": "STRING"},
        },
        Keys={
            "_email": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["email"]}],
            "purchaseId": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["purchaseId"]}],
        },
        Tags=label,
    )
    ctx.on_cleanup(_teardown(
        lambda: profiles.delete_profile_object_type(DomainName=domain, ObjectTypeName=_ORDER_TYPE), *_GONE
    ))
    pid = profiles.create_profile(DomainName=domain, EmailAddress=_BUYER, FirstName="Jane")["ProfileId"]
    ctx.on_cleanup(_teardown(lambda: profiles.delete_profile(DomainName=domain, ProfileId=pid), *_GONE))
    assert re.fullmatch(_HEX32, pid), f"CreateProfile ProfileId {pid!r} is not 32 hex characters"
    profiles.put_profile_object(
        DomainName=domain, ObjectTypeName=_ORDER_TYPE,
        Object=json.dumps({"email": _BUYER, "purchaseId": "p-42", "sku": "kettle"}),
    )
    stored = _held_objects(profiles, domain, pid)
    assert [json.loads(o["Object"])["sku"] for o in stored] == ["kettle"], (
        f"the profile holds {stored!r}, expected the one kettle purchase"
    )

    bad_name = "sim2real-lookup-without-profile"
    ctx.on_cleanup(_teardown(lambda: _drop_named_flow(connect, iid, bad_name), *_GONE))
    refused = _refusal(lambda: connect.create_contact_flow(
        InstanceId=iid, Name=bad_name, Type="CONTACT_FLOW",
        Content=_lookup_flow({"ObjectType": _ORDER_TYPE, "UseLatest": "true"}), Tags=label,
    ))
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message", ""))
    assert got == ("InvalidContactFlowException", ""), (
        f"CreateContactFlow without ProfileId answered {got!r}, expected ('InvalidContactFlowException', '')"
    )
    problems = refused.response.get("problems")
    expected = [{"message": "Action is missing required property. "
                            "Path: Actions[0].Parameters.ProfileRequestData.ProfileId"}]
    assert problems == expected, f"problems were {problems!r}, expected {expected!r}"
    listed = _flow_names(connect, iid)
    assert bad_name not in listed, f"the refused flow {bad_name!r} is listed on the instance: {sorted(listed)!r}"

    good_name = "sim2real-lookup-with-profile"
    saved = connect.create_contact_flow(
        InstanceId=iid, Name=good_name, Type="CONTACT_FLOW",
        Content=_lookup_flow({"ProfileId": "$.Attributes.who", "ObjectType": _ORDER_TYPE, "UseLatest": "true"}),
        Tags=label,
    )
    flow_id = saved["ContactFlowId"]
    ctx.on_cleanup(_teardown(
        lambda: connect.delete_contact_flow(InstanceId=iid, ContactFlowId=flow_id), *_GONE
    ))
    assert re.fullmatch(_UUID, flow_id), f"ContactFlowId {flow_id!r} is not a UUID"
    listed = _flow_names(connect, iid)
    assert good_name in listed, f"the saved flow {good_name!r} is not listed: {sorted(listed)!r}"

    # A new integration may take a moment to reach the flow runtime: a bounded number of tasks.
    attrs = {}
    for attempt in range(6):
        task = connect.start_task_contact(
            InstanceId=iid, ContactFlowId=flow_id, Name=f"sim2real purchase lookup {attempt}",
            Attributes={"who": pid},
        )
        cid = task["ContactId"]
        ctx.on_cleanup(_teardown(lambda c=cid: connect.stop_contact(InstanceId=iid, ContactId=c),
                                 "ContactNotFoundException", *_GONE))
        assert re.fullmatch(_UUID, cid), f"StartTaskContact ContactId {cid!r} is not a UUID"
        attrs = _task_attributes(connect, iid, cid)
        if attrs.get("outcome") != "error":
            break
        time.sleep(2)
    want = {"who": pid, "outcome": "found", "sku": "kettle", "purchase": "p-42"}
    assert attrs == want, f"the task's attributes were {attrs!r}, expected {want!r}"


def _held_objects(profiles, domain, pid, budget_s=60.0):
    """The purchase objects on ``pid``, read again until the new object is listed."""
    stop = time.monotonic() + budget_s
    while True:
        items = profiles.list_profile_objects(
            DomainName=domain, ObjectTypeName=_ORDER_TYPE, ProfileId=pid
        )["Items"]
        if items or time.monotonic() > stop:
            return items
        time.sleep(2)


def _drop_named_flow(connect, iid, name):
    """Delete a flow called ``name`` if one exists, for a refusal that was wrongly accepted."""
    for page in connect.get_paginator("list_contact_flows").paginate(InstanceId=iid):
        for flow in page["ContactFlowSummaryList"]:
            if flow["Name"] == name:
                connect.delete_contact_flow(InstanceId=iid, ContactFlowId=flow["Id"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

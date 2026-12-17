"""create-role-with-malformed-trust-policy-rejected-and-audited-with-its-error."""

from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-role-with-malformed-trust-policy-rejected-and-audited-with-its-error"
GROUP = "audit"
SERVICES = ["cloudtrail", "iam"]

# IAM is global: the aws partition files its management events in us-east-1.
_IAM_EVENT_REGION = "us-east-1"

# Management events reach event history within minutes; this bounds the wait for two of them.
_INDEX_BUDGET_S = 900.0
_PAGE_LIMIT = 20
_REQUEST_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ROLE_ID = re.compile(r"^AROA[A-Z0-9]{16,}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, int, str, str]:
    """(code, HTTP status, message, request id) of the refusal; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        meta = exc.response["ResponseMetadata"]
        return err["Code"], meta["HTTPStatusCode"], err.get("Message", ""), meta["RequestId"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _by_request_id(ct, start, request_ids: set) -> dict:
    """The CreateRole records since ``start`` whose requestID is one of ``request_ids``."""
    kw = {
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "CreateRole"}],
        "StartTime": start,
        "MaxResults": 50,
    }
    found: dict = {}
    for _ in range(_PAGE_LIMIT):
        page = ct.lookup_events(**kw)
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in request_ids:
                found[record["requestID"]] = (event, record)
        token = page.get("NextToken")
        if not token:
            return found
        kw["NextToken"] = token
    raise AssertionError(f"LookupEvents still paging after {_PAGE_LIMIT} pages")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:eventing",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateRole with a trust policy that is not JSON is refused MalformedPolicyDocument, creates
    no role, and is audited in us-east-1 with that errorCode and no response; the same name with a
    valid trust policy is then created and audited without one.
    """
    iam = ctx.client("iam")
    ct = ctx.client("cloudtrail", region=_IAM_EVENT_REGION)
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    role_name = ctx.unique_name("sim2real-xsvc-ctbadtrust-")
    started = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    valid_trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    # The valid document cut short: the one broken thing is that it does not parse.
    broken_trust = valid_trust[: valid_trust.index('"Statement"')]

    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    code, status, message, refused_request = _refusal(lambda: iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=broken_trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert (code, status, message) == (
        "MalformedPolicyDocument", 400, "This policy contains invalid Json"
    ), f"CreateRole with a truncated trust policy answered {(code, status, message)!r}"
    assert _REQUEST_ID.match(refused_request), f"the refusal's request id is {refused_request!r}"

    code, status, message, _ = _refusal(lambda: iam.get_role(RoleName=role_name))
    assert (code, status) == ("NoSuchEntity", 404), (
        f"GetRole after the refused CreateRole answered {(code, status)!r}"
    )
    head, tail = "The role with name ", " cannot be found."
    assert message.startswith(head) and message.endswith(tail), (
        f"GetRole's refusal was {message!r}, expected {head!r} + <role name> + {tail!r}"
    )
    assert message[len(head) : -len(tail)] == role_name, (
        f"GetRole's refusal names role {message[len(head) : -len(tail)]!r}"
    )

    created = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=valid_trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    accepted_request = created["ResponseMetadata"]["RequestId"]
    assert _REQUEST_ID.match(accepted_request), f"the create's request id is {accepted_request!r}"
    assert _ROLE_ID.match(created["Role"]["RoleId"]), (
        f"CreateRole returned RoleId {created['Role']['RoleId']!r}"
    )
    assert accepted_request != refused_request, "both CreateRole calls share one request id"
    assert created["Role"]["RoleName"] == role_name, (
        f"the control CreateRole returned RoleName {created['Role']['RoleName']!r}"
    )
    assert iam.get_role(RoleName=role_name)["Role"]["Arn"] == created["Role"]["Arn"], (
        "GetRole does not read back the role the control CreateRole created"
    )

    left = ctx.time_left()
    budget = _INDEX_BUDGET_S if left is None else max(60.0, min(_INDEX_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + budget
    wanted = {refused_request, accepted_request}
    found: dict = {}
    polls = 0
    while set(found) != wanted:
        found = _by_request_id(ct, started, wanted)
        if set(found) == wanted:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s {_IAM_EVENT_REGION} event history holds "
                f"{len(found)} of the 2 CreateRole calls; refused one found: "
                f"{refused_request in found}, accepted one found: {accepted_request in found}"
            )
        # poll-interval: LookupEvents is limited to 2 requests per second per account and Region,
        # and the events take minutes to appear, so a slower poll keeps the call count small.
        polls += 1
        time.sleep(min(2.0 * 1.5 ** polls, 20.0))

    refused_event, refused = found[refused_request]
    assert refused["errorCode"] == "MalformedPolicyDocumentException", (
        f"the refused call is audited with errorCode {refused.get('errorCode')!r}"
    )
    assert refused["errorMessage"] == "This policy contains invalid Json", (
        f"the refused call is audited with errorMessage {refused.get('errorMessage')!r}"
    )
    assert refused["responseElements"] is None, (
        f"the refused call is audited with responseElements {refused['responseElements']!r}"
    )
    assert refused["userIdentity"]["arn"] == caller_arn, "the refused call names another caller"
    assert refused_event["ReadOnly"] == "false", f"ReadOnly is {refused_event['ReadOnly']!r}"

    accepted_event, accepted = found[accepted_request]
    assert "errorCode" not in accepted, (
        f"the accepted call is audited with errorCode {accepted['errorCode']!r}"
    )
    assert accepted["responseElements"]["role"]["roleId"] == created["Role"]["RoleId"], (
        "the accepted call's responseElements do not carry the RoleId it returned"
    )
    assert {"ResourceType": "AWS::IAM::Role", "ResourceName": role_name} in (
        accepted_event["Resources"]
    ), f"the accepted call's Resources are {accepted_event['Resources']!r}"
    assert refused_event["EventId"] != accepted_event["EventId"], "both calls share one event"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

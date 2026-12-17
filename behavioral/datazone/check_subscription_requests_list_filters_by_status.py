"""subscription-requests-list-filters-by-status."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-requests-list-filters-by-status"
GROUP = "state-machine"
SERVICES = ["datazone"]

_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")
_REQUESTER_ACTIONS = [
    "datazone:CreateSubscriptionRequest",
    "datazone:GetSubscriptionRequestDetails",
    "datazone:ListSubscriptionRequests",
    "datazone:UpdateSubscriptionRequest",
    "datazone:DeleteSubscriptionRequest",
    "datazone:RejectSubscriptionRequest",
]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListSubscriptionRequests filtered by listing and status lists a request under PENDING, and
    after it is rejected lists it under REJECTED and no longer under PENDING.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_ListSubscriptionRequests.html
    """
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx)
    producer_id = _own_project(ctx, dz, domain_id)
    consumer_id = _own_project(ctx, dz, domain_id)
    listing_id = _published_listing(ctx, dz, domain_id, producer_id)
    asker = _consumer_only_identity(ctx, dz, domain_id, consumer_id)

    reason = "inventory forecast inputs"
    pending = _open_request(ctx, asker, domain_id, consumer_id, listing_id, reason)
    request_id = pending["id"]
    assert pending["status"] == "PENDING", f"request status after create is {pending['status']!r}"

    page = _until(
        ctx,
        lambda: dz.list_subscription_requests(
            domainIdentifier=domain_id, subscribedListingId=listing_id, status="PENDING"
        )["items"],
        lambda items: request_id in [i["id"] for i in items],
        "the pending request in ListSubscriptionRequests",
    )
    item = next(i for i in page if i["id"] == request_id)
    assert item["status"] == "PENDING", f"listed status is {item['status']!r}"
    assert item["domainId"] == domain_id, f"listed domainId is {item['domainId']!r}"
    assert item["requestReason"] == reason, f"listed requestReason is {item['requestReason']!r}"
    assert [x["id"] for x in item["subscribedListings"]] == [listing_id], (
        f"listed subscribedListings are {item['subscribedListings']!r}"
    )
    assert item["subscribedPrincipals"][0]["project"]["id"] == consumer_id, (
        f"listed subscribedPrincipals are {item['subscribedPrincipals']!r}"
    )
    accepted = _request_ids(dz, domain_id, listing_id, "ACCEPTED")
    assert request_id not in accepted, f"a pending request is listed as ACCEPTED: {accepted!r}"

    dz.reject_subscription_request(domainIdentifier=domain_id, identifier=request_id)
    _until(
        ctx,
        lambda: _request_ids(dz, domain_id, listing_id, "REJECTED"),
        lambda ids: request_id in ids,
        "the rejected request under status REJECTED",
    )
    still = _until(
        ctx,
        lambda: _request_ids(dz, domain_id, listing_id, "PENDING"),
        lambda ids: request_id not in ids,
        "the rejected request leaving status PENDING",
    )
    assert request_id not in still, f"the rejected request is still listed PENDING: {still!r}"


def _gone(undo, *not_found):
    """A teardown where only the resource's own not-found codes count as already deleted."""

    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _do


def _until(ctx, read, done, what, *, cap_s=240.0):
    """Read until ``done(value)``, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = min(cap_s, max(10.0, (left if left is not None else cap_s) - 15.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _own_domain(ctx):
    """A domain with its own execution role; teardown waits for the domain to go before the role."""
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    role = ctx.unique_name("sim2real-dzx-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "datazone-check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-dz-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=name, domainExecutionRole=arn, description="test domain", tags={"datazone-check": CHECK}
            )
            break
        except ClientError as exc:
            # A new execution role is not assumable until IAM propagates it.
            msg = exc.response["Error"].get("Message", "")
            if not msg.startswith("Unable to assume role") or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    domain_id = created["id"]
    assert re.fullmatch(r"dzd[-_][a-zA-Z0-9_-]{1,36}", domain_id), f"domain id {domain_id!r}"

    def _drop_domain():
        try:
            dz.delete_domain(identifier=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        _until(ctx, lambda: _listed_status(dz, domain_id), lambda s: s in (None, "DELETED"),
               f"domain {domain_id} deletion", cap_s=120.0)

    ctx.on_cleanup(_drop_domain, holds_earlier=True)
    _until(ctx, lambda: dz.get_domain(identifier=domain_id)["status"], lambda s: s == "AVAILABLE",
           f"domain {domain_id} AVAILABLE")
    return domain_id


def _listed_status(dz, domain_id):
    """The domain's status in ListDomains, or None once it is no longer listed."""
    for page in dz.get_paginator("list_domains").paginate():
        for item in page["items"]:
            if item["id"] == domain_id:
                return item["status"]
    return None


def _own_project(ctx, dz, domain_id):
    project_id = dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-p-")
    )["id"]
    assert _ID.fullmatch(project_id), f"project id {project_id!r}"
    ctx.on_cleanup(_gone(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
        "ResourceNotFoundException",
    ))
    return project_id


def _published_listing(ctx, dz, domain_id, project_id):
    """A custom asset of a form-less type, published to the catalog; returns the listing id."""
    type_name = ctx.unique_name("Sim2realType")
    dz.create_asset_type(
        domainIdentifier=domain_id, name=type_name, formsInput={},
        owningProjectIdentifier=project_id,
    )
    ctx.on_cleanup(_gone(
        lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=type_name),
        "ResourceNotFoundException",
    ))
    asset_id = dz.create_asset(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-a-"),
        typeIdentifier=type_name, owningProjectIdentifier=project_id,
    )["id"]
    ctx.on_cleanup(_gone(
        lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
        "ResourceNotFoundException",
    ))
    listing_id = dz.create_listing_change_set(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET", action="PUBLISH"
    )["listingId"]
    assert _ID.fullmatch(listing_id), f"listing id {listing_id!r}"
    ctx.on_cleanup(_gone(
        lambda: dz.delete_listing(domainIdentifier=domain_id, identifier=listing_id),
        "ResourceNotFoundException",
    ))
    _until(ctx, lambda: dz.get_listing(domainIdentifier=domain_id, identifier=listing_id)["status"],
           lambda s: s == "ACTIVE", f"listing {listing_id} ACTIVE", cap_s=120.0)
    return listing_id


def _consumer_only_identity(ctx, dz, domain_id, consumer_id):
    """A role that is a contributor of the consumer project only, so its requests need review."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dzr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "datazone-check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="requester",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _REQUESTER_ACTIONS, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="requester"), "NoSuchEntity"
    ))

    profile = dz.create_user_profile(domainIdentifier=domain_id, userIdentifier=arn, userType="IAM_ROLE")
    dz.create_project_membership(
        domainIdentifier=domain_id, projectIdentifier=consumer_id,
        member={"userIdentifier": profile["id"]}, designation="PROJECT_CONTRIBUTOR",
    )
    ctx.on_cleanup(_gone(
        lambda: dz.delete_project_membership(
            domainIdentifier=domain_id, projectIdentifier=consumer_id,
            member={"userIdentifier": profile["id"]},
        ),
        "ResourceNotFoundException",
    ))

    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=arn, RoleSessionName="requester")["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy is not effective until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(2 * (attempt + 1))
    return ctx.client("datazone", creds={
        "aws_access_key_id": got["AccessKeyId"],
        "aws_secret_access_key": got["SecretAccessKey"],
        "aws_session_token": got["SessionToken"],
    })


def _open_request(ctx, asker, domain_id, consumer_id, listing_id, reason):
    """Create the request as the consumer-only identity; its delete is the producer's cleanup."""
    made = None
    for attempt in range(10):
        try:
            made = asker.create_subscription_request(
                domainIdentifier=domain_id,
                subscribedPrincipals=[{"project": {"identifier": consumer_id}}],
                subscribedListings=[{"identifier": listing_id}],
                requestReason=reason,
            )
            break
        except ClientError as exc:
            # The role's inline policy reaches DataZone only after IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(2 * (attempt + 1))
    request_id = made["id"]
    assert _ID.fullmatch(request_id), f"subscription request id {request_id!r}"
    dz = ctx.client("datazone")
    ctx.on_cleanup(_gone(
        lambda: dz.delete_subscription_request(domainIdentifier=domain_id, identifier=request_id),
        "ResourceNotFoundException",
    ))
    return made


def _request_ids(dz, domain_id, listing_id, status):
    """Every subscription request id on the listing with ``status``, across all pages."""
    ids, token = [], None
    while True:
        page = dz.list_subscription_requests(
            domainIdentifier=domain_id, subscribedListingId=listing_id, status=status,
            **({"nextToken": token} if token else {}),
        )
        ids.extend(item["id"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

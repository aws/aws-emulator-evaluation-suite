"""subscription-grant-delete-while-grant-pending-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-grant-delete-while-grant-pending-rejected"
GROUP = "subscriptions"
SERVICES = ["datazone"]

_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")
_GONE = ("ResourceNotFoundException",)
_DATAZONE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Polls ``read()`` until ``done(value)``; raises naming ``what`` when time runs out."""
    deadline = time.monotonic() + max(floor_s, min(600.0, ctx.time_left() - 120.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never happened; last read {last!r}")
        time.sleep(2)


def _gone(read, codes=_GONE) -> bool:
    """True once ``read()`` raises one of ``codes``; any other error raises."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in codes:
            return True
        raise
    return False


def _role(ctx, iam, prefix: str, inline: dict | None) -> str:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_DATAZONE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(
            RoleName=name, PolicyName="grant-reads", PolicyDocument=json.dumps(inline)
        )
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant-reads"), "NoSuchEntity"
        ))
    return arn


def _create_domain(ctx, dz, exec_role: str) -> str:
    """CreateDomain, retried a bounded number of times while IAM propagates the new role."""
    name = ctx.unique_name("sim2real-behav-dz-")
    for attempt in range(10):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=exec_role, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))

    def delete_domain() -> None:
        dz.delete_domain(identifier=domain_id)
        # A deleted domain's GetDomain answers AccessDeniedException rather than not-found.
        _wait_for(ctx, lambda: _gone(lambda: dz.get_domain(identifier=domain_id),
                                     _GONE + ("AccessDeniedException",)), bool,
                  f"deletion of domain {domain_id}")

    ctx.on_cleanup(_teardown(delete_domain, *_GONE))
    _wait_for(ctx, lambda: dz.get_domain(identifier=domain_id)["status"],
              lambda s: s in ("AVAILABLE", "CREATION_FAILED"), "domain creation")
    status = dz.get_domain(identifier=domain_id)["status"]
    assert status == "AVAILABLE", f"domain settled on {status!r}, expected 'AVAILABLE'"
    return domain_id


def _first_use(call):
    """Runs ``call``, retried a bounded number of times while the new execution role propagates."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _project(ctx, dz, domain_id: str) -> str:
    name = ctx.unique_name("sim2real-behav-dz-proj-")
    project_id = _first_use(
        lambda: dz.create_project(domainIdentifier=domain_id, name=name)
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_project(dz, domain_id, project_id), *_GONE))
    return project_id


def _delete_project(dz, domain_id: str, project_id: str) -> None:
    """DeleteProject, retried with backoff while a just-revoked subscription is still released."""
    for attempt in range(8):
        try:
            dz.delete_project(domainIdentifier=domain_id, identifier=project_id)
            return
        except ClientError as exc:
            held = "Subscriptions found" in exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "ValidationException" or not held or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 30))


def _published_listing(ctx, dz, domain_id: str, project_id: str):
    """Publishes an asset of a custom asset type.

    Returns (type, asset id, asset revision, listing id, listing revision).
    """
    type_name = ctx.unique_name("Sim2realBehavReport")
    dz.create_asset_type(
        domainIdentifier=domain_id, name=type_name, formsInput={},
        owningProjectIdentifier=project_id,
    )
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=type_name), *_GONE
    ))
    asset = dz.create_asset(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-behav-dz-report-"),
        typeIdentifier=type_name, owningProjectIdentifier=project_id,
    )
    asset_id = asset["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id), *_GONE
    ))
    listing_id = dz.create_listing_change_set(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET", action="PUBLISH"
    )["listingId"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_listing(domainIdentifier=domain_id, identifier=listing_id), *_GONE
    ))
    listing = _wait_for(
        ctx, lambda: dz.get_listing(domainIdentifier=domain_id, identifier=listing_id),
        lambda r: r["status"] in ("ACTIVE", "INACTIVE"), "listing publication",
    )
    assert listing["status"] == "ACTIVE", f"listing settled on {listing['status']!r}"
    return type_name, asset_id, asset["revision"], listing_id, listing["listingRevision"]


def _environment(ctx, dz, domain_id: str, project_id: str, env_role: str) -> str:
    blueprints = dz.list_environment_blueprints(
        domainIdentifier=domain_id, managed=True, name="CustomAwsService"
    )["items"]
    assert len(blueprints) == 1, f"managed CustomAwsService blueprints: {blueprints!r}"
    blueprint_id = blueprints[0]["id"]
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id,
        enabledRegions=[ctx.region],
    )
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_environment_blueprint_configuration(
            domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id
        ), *_GONE,
    ))
    env_id = dz.create_environment(
        domainIdentifier=domain_id, projectIdentifier=project_id,
        name=ctx.unique_name("sim2real-behav-dz-env-"),
        environmentBlueprintIdentifier=blueprint_id,
        environmentAccountIdentifier=ctx.account, environmentAccountRegion=ctx.region,
    )["id"]

    def delete_environment() -> None:
        dz.delete_environment(domainIdentifier=domain_id, identifier=env_id)
        _wait_for(ctx, lambda: _gone(
            lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id)
        ), bool, f"deletion of environment {env_id}")

    ctx.on_cleanup(_teardown(delete_environment, *_GONE))
    env = _wait_for(
        ctx, lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
        lambda r: r["status"] not in ("CREATING", "UPDATING"), "environment creation",
    )
    # An environment of this blueprint provisions nothing and stays DISABLED until it has a role.
    assert env["status"] == "DISABLED", f"role-less environment settled on {env['status']!r}"
    dz.associate_environment_role(
        domainIdentifier=domain_id, environmentIdentifier=env_id, environmentRoleArn=env_role
    )
    ctx.on_cleanup(_teardown(
        lambda: dz.disassociate_environment_role(
            domainIdentifier=domain_id, environmentIdentifier=env_id, environmentRoleArn=env_role
        ), *_GONE,
    ))
    env = _wait_for(
        ctx, lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
        lambda r: r["status"] not in ("DISABLED", "UPDATING"), "environment activation",
    )
    assert env["status"] == "ACTIVE", f"environment with a role settled on {env['status']!r}"
    return env_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSubscriptionGrant refuses a grant whose asset is still GRANT_PENDING and leaves it
    intact; once the asset is reported GRANTED the identical delete is accepted and starts a revoke.
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    exec_role = _role(ctx, iam, "sim2real-behav-dz-exec-", None)
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["datazone:GetSubscriptionGrant"], "Resource": "*"}]}
    env_role = _role(ctx, iam, "sim2real-behav-dz-envrole-", reads)
    access_role = _role(ctx, iam, "sim2real-behav-dz-access-", reads)

    domain_id = _create_domain(ctx, dz, exec_role)
    producer = _project(ctx, dz, domain_id)
    consumer = _project(ctx, dz, domain_id)
    type_name, asset_id, asset_revision, listing_id, revision = _published_listing(
        ctx, dz, domain_id, producer
    )
    env_id = _environment(ctx, dz, domain_id, consumer, env_role)

    target = dz.create_subscription_target(
        domainIdentifier=domain_id, environmentIdentifier=env_id,
        name=ctx.unique_name("sim2real-behav-dz-target-"), type="BaseSubscriptionTargetType",
        provider="ReportShare", subscriptionTargetConfig=[], authorizedPrincipals=[env_role],
        manageAccessRole=access_role, applicableAssetTypes=[type_name],
        subscriptionGrantCreationMode="MANUAL",
    )
    target_id = target["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_subscription_target(
            domainIdentifier=domain_id, environmentIdentifier=env_id, identifier=target_id
        ), *_GONE,
    ))

    request = dz.create_subscription_request(
        domainIdentifier=domain_id,
        subscribedPrincipals=[{"project": {"identifier": consumer}}],
        subscribedListings=[{"identifier": listing_id}],
        requestReason="weekly report review",
    )
    if request["status"] == "PENDING":
        dz.accept_subscription_request(domainIdentifier=domain_id, identifier=request["id"])
    subs = _wait_for(
        ctx, lambda: dz.list_subscriptions(
            domainIdentifier=domain_id, subscriptionRequestIdentifier=request["id"])["items"],
        lambda items: len(items) == 1, "the approved subscription",
    )
    sub_id = subs[0]["id"]

    def revoke() -> None:
        dz.revoke_subscription(domainIdentifier=domain_id, identifier=sub_id)
        _wait_for(ctx, lambda: dz.get_subscription(domainIdentifier=domain_id, identifier=sub_id),
                  lambda r: r["status"] == "REVOKED", f"revocation of subscription {sub_id}")

    ctx.on_cleanup(_teardown(revoke, *_GONE))

    created = dz.create_subscription_grant(
        domainIdentifier=domain_id, environmentIdentifier=env_id,
        subscriptionTargetIdentifier=target_id,
        grantedEntity={"listing": {"identifier": listing_id, "revision": revision}},
    )
    grant_id = created["id"]
    ctx.on_cleanup(lambda: _retire_grant(ctx, dz, domain_id, grant_id, asset_id))
    assert _ID.match(grant_id), f"grant id {grant_id!r} does not match {_ID.pattern}"
    pending = [{"assetId": asset_id, "assetRevision": asset_revision, "status": "GRANT_PENDING"}]
    assert (created["status"], created["assets"]) == ("PENDING", pending), (
        f"a new grant to a custom target was {created['status']!r} with {created['assets']!r}"
    )

    refused = _refusal(
        lambda: dz.delete_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
    )
    assert refused == (
        "ConflictException", "Unable to delete SubscriptionGrant with status GRANT_PENDING."
    ), f"deleting a GRANT_PENDING grant gave {refused!r}"
    kept = dz.get_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
    assert (kept["status"], kept["assets"]) == ("PENDING", pending), (
        f"the refused delete left the grant {kept['status']!r} with {kept['assets']!r}"
    )
    assert kept["subscriptionTargetId"] == target_id, (
        f"grant target is {kept['subscriptionTargetId']!r}"
    )

    dz.update_subscription_grant_status(
        domainIdentifier=domain_id, identifier=grant_id, assetIdentifier=asset_id, status="GRANTED"
    )
    granted = [dict(pending[0], status="GRANTED")]
    done = dz.get_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
    assert (done["status"], done["assets"]) == ("COMPLETED", granted), (
        f"a grant whose only asset is GRANTED read back {done['status']!r} with {done['assets']!r}"
    )
    deleted = dz.delete_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
    assert deleted["id"] == grant_id, f"DeleteSubscriptionGrant answered for {deleted['id']!r}"
    revoking = dz.get_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
    assert revoking["assets"] == [dict(pending[0], status="REVOKE_PENDING")], (
        f"the accepted delete left the asset {revoking['assets']!r}, expected REVOKE_PENDING"
    )

def _refusal(call):
    """(code, message) of the refusal ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _retire_grant(ctx, dz, domain_id: str, grant_id: str, asset_id: str) -> None:
    """Walks the grant to gone as a fulfiller would: reports each pending step, then deletes."""
    deadline = time.monotonic() + max(60.0, min(300.0, ctx.time_left() - 60.0))
    for _ in range(12):
        try:
            grant = dz.get_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        states = {a["status"] for a in grant["assets"]}
        if states & {"GRANT_PENDING", "GRANT_IN_PROGRESS"}:
            report = "GRANTED"
        elif states & {"REVOKE_PENDING", "REVOKE_IN_PROGRESS"}:
            report = "REVOKED"
        else:
            report = None
        if report:
            dz.update_subscription_grant_status(
                domainIdentifier=domain_id, identifier=grant_id, assetIdentifier=asset_id,
                status=report,
            )
        else:
            try:
                dz.delete_subscription_grant(domainIdentifier=domain_id, identifier=grant_id)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"grant {grant_id} still present after cleanup: {grant!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""account-pool-lifecycle."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "account-pool-lifecycle"
GROUP = "state-machine"
SERVICES = ["datazone"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAccountPool/UpdateAccountPool/DeleteAccountPool round-trip through Get/List."""
    dz = ctx.client("datazone")
    domain = _create_domain(ctx)

    name = ctx.unique_name("sim2real-dz-pool-")
    created = dz.create_account_pool(
        domainIdentifier=domain["id"],
        name=name,
        resolutionStrategy="MANUAL",
        accountSource={"accounts": [{"awsAccountId": "123456789012", "supportedRegions": [ctx.region]}]},
    )
    pool_id = created["id"]
    assert created["resolutionStrategy"] == "MANUAL", (
        f"expected resolutionStrategy MANUAL on create, got {created['resolutionStrategy']!r}"
    )

    got = dz.get_account_pool(domainIdentifier=domain["id"], identifier=pool_id)
    assert got["name"] == name, f"expected GetAccountPool name {name!r}, got {got['name']!r}"

    listed = _poll_until_listed(dz, domain["id"], pool_id)
    assert any(item["id"] == pool_id for item in listed), (
        f"expected pool {pool_id} in ListAccountPools items after a bounded wait for listing "
        f"consistency, got ids {[i['id'] for i in listed]}"
    )

    renamed = ctx.unique_name("sim2real-dz-pool-renamed-")
    dz.update_account_pool(domainIdentifier=domain["id"], identifier=pool_id, name=renamed)
    got2 = dz.get_account_pool(domainIdentifier=domain["id"], identifier=pool_id)
    assert got2["name"] == renamed, (
        f"expected GetAccountPool name {renamed!r} after UpdateAccountPool, got {got2['name']!r}"
    )

    dz.delete_account_pool(domainIdentifier=domain["id"], identifier=pool_id)
    code, message = _error(lambda: dz.get_account_pool(domainIdentifier=domain["id"], identifier=pool_id))
    assert code == "ResourceNotFoundException", (
        f"expected GetAccountPool on deleted pool {pool_id} to raise ResourceNotFoundException, got {code!r}"
    )
    assert message == "Account Pool not found", (
        f"expected GetAccountPool on deleted pool {pool_id} to say 'Account Pool not found', got {message!r}"
    )

    update_code, update_message = _error(
        lambda: dz.update_account_pool(domainIdentifier=domain["id"], identifier=pool_id, name="anything")
    )
    assert update_code == "ResourceNotFoundException", (
        f"expected UpdateAccountPool on deleted pool {pool_id} to raise ResourceNotFoundException, "
        f"got {update_code!r}"
    )
    assert update_message == "Account Pool not found", (
        f"expected UpdateAccountPool on deleted pool {pool_id} to say 'Account Pool not found', "
        f"got {update_message!r}"
    )


# ===== helpers =====
def _safe(fn, deadline_s=60.0):
    """Teardown: a resource already gone is fine; ConflictException (a dependent resource is still
    being released) is retried to a deadline; every other error raises."""
    def _wrapped():
        from botocore.exceptions import ClientError

        deadline = time.monotonic() + deadline_s
        while True:
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code in ("ResourceNotFoundException", "NoSuchEntity"):
                    return
                if code != "ConflictException" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)

    return _wrapped


def _error(fn):
    """Call fn(); return its (code, message). An unexpected SUCCESS raises, because a target that
    accepts what real AWS refuses must not be reported as a mere code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}")


def _poll_until_listed(dz, domain_id, pool_id, timeout_s=60.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    listed = []
    while time.monotonic() < deadline:
        listed = dz.list_account_pools(domainIdentifier=domain_id)["items"]
        if any(item["id"] == pool_id for item in listed):
            return listed
        time.sleep(interval_s)
    return listed


def _create_domain(ctx):
    dz = ctx.client("datazone")
    role_arn = _create_domain_execution_role(ctx)
    service_role_arn = _create_domain_service_role(ctx)
    name = ctx.unique_name("sim2real-dz-domain-")
    created = _create_domain_call(
        dz, name, role_arn, tags={"sim2real": "true"}, domain_version="V2", service_role_arn=service_role_arn
    )
    domain_id = created["id"]
    ctx.on_cleanup(
        _safe(lambda: dz.delete_domain(identifier=domain_id, cascadeDelete=True))
    )
    return _wait_domain_available(ctx, domain_id)


def _create_domain_execution_role(ctx):

    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dz-exec-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datazone.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
            }
        ],
    }
    role = _create_role_with_retry(
        iam, role_name, trust_policy, tags=[{"Key": "sim2real", "Value": "true"}]
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role_name)))
    return role_arn


def _create_domain_service_role(ctx):
    """A V2 domain's `serviceRole` — the role DataZone assumes to manage the domain itself."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dz-svc-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datazone.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
            }
        ],
    }
    role = _create_role_with_retry(
        iam, role_name, trust_policy, tags=[{"Key": "sim2real", "Value": "true"}]
    )
    role_arn = role["Role"]["Arn"]
    iam.attach_role_policy(
        RoleName=role_name, PolicyArn="arn:aws:iam::aws:policy/AmazonDataZoneFullAccess"
    )
    # LIFO teardown: the policy is detached before the role is deleted.
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role_name)))
    ctx.on_cleanup(
        _safe(
            lambda: iam.detach_role_policy(
                RoleName=role_name, PolicyArn="arn:aws:iam::aws:policy/AmazonDataZoneFullAccess"
            )
        )
    )
    return role_arn


def _create_role_with_retry(iam, role_name, trust_policy, tags=None, timeout_s=60.0):
    import json

    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return iam.create_role(
                RoleName=role_name,
                AssumeRolePolicyDocument=json.dumps(trust_policy),
                Tags=tags or [],
            )
        except Exception as exc:
            last_exc = exc
            time.sleep(3)
    raise last_exc


def _create_domain_call(dz, name, role_arn, tags=None, domain_version=None, service_role_arn=None, timeout_s=60.0):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_exc = None
    kwargs = {"name": name, "domainExecutionRole": role_arn, "tags": tags or {}}
    if domain_version is not None:
        kwargs["domainVersion"] = domain_version
    if service_role_arn is not None:
        kwargs["serviceRole"] = service_role_arn
    while time.monotonic() < deadline:
        try:
            return dz.create_domain(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("ValidationException", "AccessDeniedException"):
                last_exc = exc
                time.sleep(3)
                continue
            raise
    raise last_exc


def _wait_domain_available(ctx, domain_id, timeout_s=900.0):
    dz = ctx.client("datazone")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        resp = dz.get_domain(identifier=domain_id)
        last = resp
        if resp["status"] == "AVAILABLE":
            return resp
        if resp["status"] == "CREATION_FAILED":
            raise AssertionError(f"domain {domain_id} creation failed: {resp}")
        time.sleep(5)
    raise AssertionError(f"domain {domain_id} did not become AVAILABLE in time: {last}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

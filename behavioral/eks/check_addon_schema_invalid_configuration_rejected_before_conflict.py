"""addon-schema-invalid-configuration-rejected-before-conflict."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "addon-schema-invalid-configuration-rejected-before-conflict"
GROUP = "addon-validation-ordering"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"
_VALID = '{"useFIPS": true}'
#: Two distinct schema violations: the right key with the wrong JSON type, and a misspelt key the
#: closed schema does not declare.
_WRONG_TYPE = '{"useFIPS": "true"}'
_UNKNOWN_KEY = '{"useFips": true}'
_WRONG_TYPE_MESSAGE = (
    "ConfigurationValue provided in request is not supported: Json schema validation failed "
    "with error: [$.useFIPS: string found, boolean expected]"
)
_UNKNOWN_KEY_MESSAGE = (
    "ConfigurationValue provided in request is not supported: Json schema validation failed "
    "with error: [$.useFips: is not defined in the schema and the schema does not allow "
    "additional properties]"
)
_CLUSTER_DEADLINE_S = 1500.0
_ROLE_DEADLINE_S = 120.0
_EKS_UNSUPPORTED_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "cac1-az3"})
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A schema-invalid add-on configuration is refused InvalidParameterException before any
    state conflict is: validation runs first even against a duplicate-create or an in-use
    add-on, on a cluster still CREATING.
    """
    eks = ctx.client("eks")
    cluster = _create_cluster(ctx)

    for doc, message in ((_WRONG_TYPE, _WRONG_TYPE_MESSAGE), (_UNKNOWN_KEY, _UNKNOWN_KEY_MESSAGE)):
        got = _error_code(lambda d=doc: eks.create_addon(
            clusterName=cluster, addonName=_ADDON, configurationValues=d))
        assert got == ("InvalidParameterException", message), f"installing with {doc} gave {got!r}"
    listed = eks.list_addons(clusterName=cluster).get("addons")
    assert listed == [], f"two refused installs left add-ons on {cluster}: {listed!r}"

    # Positive control: the valid document installs and is stored as sent.
    created = eks.create_addon(clusterName=cluster, addonName=_ADDON, configurationValues=_VALID,
                               resolveConflicts="OVERWRITE")["addon"]
    ctx.on_cleanup(lambda: _drop_addon(ctx, cluster))
    assert created["status"] == "CREATING", f"the valid install answered {created['status']!r}"
    stored = eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"]
    assert stored.get("configurationValues") == _VALID, (
        f"the install stored {stored.get('configurationValues')!r}, sent {_VALID!r}"
    )

    conflict = _error_code(lambda: eks.create_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues=_VALID))
    assert conflict == ("ResourceInUseException", "Addon already exists."), (
        f"a second valid install gave {conflict!r}"
    )
    invalid_dup = _error_code(lambda: eks.create_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues=_WRONG_TYPE))
    assert invalid_dup == ("InvalidParameterException", _WRONG_TYPE_MESSAGE), (
        f"a second, schema-invalid install gave {invalid_dup!r}; validation must precede the "
        f"already-exists conflict"
    )
    busy = _error_code(lambda: eks.update_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues='{"useFIPS": false}'))
    assert busy == (
        "ResourceInUseException",
        f"Addon {_ADDON} cannot be updated as it is currently in CREATING state",
    ), f"re-configuring a CREATING add-on gave {busy!r}"

    after = eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"]
    assert after.get("configurationValues") == _VALID, (
        f"after the refusals the add-on holds {after.get('configurationValues')!r}, not {_VALID!r}"
    )
    assert json.loads(after["configurationValues"]) == {"useFIPS": True}, after["configurationValues"]


# ===== helpers =====
def _create_cluster(ctx) -> str:
    """A node-less cluster in two subnets of the shared network, its role and its delete
    registered first."""
    from botocore.exceptions import ClientError

    iam, eks = ctx.client("iam"), ctx.client("eks")
    role = ctx.unique_name("sim2real-scn-efsfips-role-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"]}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY)

    name = ctx.unique_name("sim2real-scn-efsfips-")
    ctx.on_cleanup(lambda: _drop_cluster(ctx, name))  # BEFORE the create
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            eks.create_cluster(name=name, roleArn=arn,
                               resourcesVpcConfig={"subnetIds": _two_subnets(ctx)},
                               tags={"sim2real": CHECK})
            return name
        except ClientError as exc:
            # A role created seconds ago is not yet assumable by EKS; that refusal names the role.
            fresh_role = (exc.response["Error"]["Code"] == "InvalidParameterException"
                          and "role" in str(exc).lower())
            if not fresh_role or time.monotonic() > deadline:
                raise
            time.sleep(5.0)


def _two_subnets(ctx) -> list:
    """Two EKS-capable subnets, in distinct zones, from the run's own shared network."""
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"]
    by_zone = {}
    for s in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        if s["AvailabilityZoneId"] not in _EKS_UNSUPPORTED_ZONE_IDS:
            by_zone.setdefault(s["AvailabilityZoneId"], s["SubnetId"])
    picked = list(by_zone.values())[:2]
    assert len(picked) == 2, f"need two EKS-capable subnets in the shared network, found {by_zone!r}"
    return picked


def _status(fn) -> str:
    """The resource's status, or GONE once it raises ResourceNotFoundException."""
    from botocore.exceptions import ClientError

    try:
        return fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _wait(fn, done, deadline_s: float, what: str) -> str:
    deadline = time.monotonic() + deadline_s
    while True:
        status = _status(fn)
        if done(status):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} after {deadline_s}s")
        time.sleep(2.0)


def _drop_addon(ctx, cluster: str) -> None:
    """Delete the add-on. A CREATING add-on may refuse; deleting the cluster then removes it."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("eks").delete_addon(clusterName=cluster, addonName=_ADDON)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException",
                                                 "ResourceInUseException"):
            raise


def _drop_cluster(ctx, name: str) -> None:
    """Delete the cluster and wait until it is gone.

    EKS accepts DeleteCluster while the control plane is still CREATING (measured: gone in about
    a minute), so the teardown does not wait out the 7-10 minute creation. A refusal as in-use is
    retried until the deadline.
    """
    from botocore.exceptions import ClientError

    eks = ctx.client("eks")
    deadline = time.monotonic() + _CLUSTER_DEADLINE_S
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(15.0)
    _wait(lambda: eks.describe_cluster(name=name)["cluster"]["status"],
          lambda s: s == "GONE", _CLUSTER_DEADLINE_S, f"cluster {name} deletion")


def _drop_role(ctx, role: str) -> None:
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntityException":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntityException":
            raise


def _error_code(fn) -> tuple[str, str | None]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

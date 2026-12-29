"""update-identity-store-bare-vpc-id-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-identity-store-bare-vpc-id-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

_ABSENT_STORE = "d-0000000000"
_VPC_ID = "vpc-0a1b2c3d"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """UpdateIdentityStore takes ApiRestrictSourceVpcs entries only as VPC ARNs: a bare VPC id is refused,
    and the refused request leaves the store's own description, network configuration included, as it was."""
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    store_id = _own_store(ctx, sso)
    before = _description(ids, store_id)

    vpc_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc/{_VPC_ID}"
    # The ARN form of the same id passes validation: only the absent store refuses it.
    neighbour = _refusal(lambda: ids.update_identity_store(
        IdentityStoreId=_ABSENT_STORE,
        NetworkConfiguration={"VpceAccessRequired": False, "ApiRestrictSourceVpcs": [vpc_arn]},
    ))
    assert neighbour == ("ResourceNotFoundException", f"IdentityStore not present for IdentityStoreId: {_ABSENT_STORE}"), (
        f"expected a VPC ARN on an absent store to be refused as not found, got {neighbour!r}"
    )

    refused = _refusal(lambda: ids.update_identity_store(
        IdentityStoreId=store_id,
        NetworkConfiguration={"VpceAccessRequired": False, "ApiRestrictSourceVpcs": [_VPC_ID]},
    ))
    assert refused == ("ValidationException", _bad_vpc_message()), (
        f"expected the bare VPC id to be refused with {_bad_vpc_message()!r}, got {refused!r}"
    )

    after = _description(ids, store_id)
    assert after == before, f"expected the refused update to leave the description {before!r} unchanged, got {after!r}"


def _bad_vpc_message():
    return (
        f"1 validation error detected: Value '[{_VPC_ID}]' at 'networkConfiguration.apiRestrictSourceVpcs' "
        "failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than "
        "or equal to 128, Member must have length greater than or equal to 12, Member must satisfy regular "
        "expression pattern: arn:aws(-[a-z]{1,5}){0,3}:ec2:[a-z]{2,4}(-[a-z]{1,10}){1,3}-[0-9]{1,2}:"
        "[0-9]{12}:vpc/vpc-([0-9a-f]){8}(([0-9a-f]){9})?, Member must not be null]"
    )


def _description(ids, store_id):
    """Everything DescribeIdentityStore says about the store, without the per-call metadata."""
    desc = ids.describe_identity_store(IdentityStoreId=store_id)
    desc.pop("ResponseMetadata", None)
    assert desc.get("IdentityStoreId") == store_id, f"expected store {store_id!r}, got {desc!r}"
    return desc


def _refusal(call):
    """Return (code, message) of the refusal; an accepted call is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the request was accepted: {answer!r}")


def _own_store(ctx, sso):
    """Create this check's Identity Center instance and return its identity store id once ACTIVE."""
    name = ctx.unique_name("sim2real-idc-")
    arn = None
    for attempt in range(8):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": name}])["InstanceArn"]
            break
        except ClientError as exc:
            # The account's single instance slot can stay held briefly after a delete.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(30, 2 * 2 ** attempt))
    ctx.on_cleanup(lambda a=arn: _remove_instance(ctx, sso, a))
    assert re.fullmatch(r"arn:aws[a-z-]*:sso:::instance/ssoins-[0-9a-f]{16}", arn), f"unexpected InstanceArn {arn!r}"
    desc = _wait(ctx, lambda: _ready(sso, arn), "the instance to be ACTIVE with an identity store")
    store_id = desc["IdentityStoreId"]
    assert re.fullmatch(r"d-[0-9a-f]{10}", store_id), f"unexpected IdentityStoreId {store_id!r}"
    return store_id


def _ready(sso, arn):
    desc = sso.describe_instance(InstanceArn=arn)
    return desc if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId") else None


def _remove_instance(ctx, sso, arn):
    sso.delete_instance(InstanceArn=arn)
    _wait(ctx, lambda: arn not in _instance_arns(sso) or None, "the instance to be deleted")


def _instance_arns(sso):
    arns, token = set(), None
    while True:
        page = sso.list_instances(**({"NextToken": token} if token else {}))
        arns |= {i["InstanceArn"] for i in page.get("Instances", [])}
        token = page.get("NextToken")
        if not token:
            return arns


def _wait(ctx, read, what, cap=300.0):
    left = ctx.time_left()
    cap = cap if left is None else max(5.0, min(cap, left - 30))
    deadline = time.monotonic() + cap
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {cap:.0f}s waiting for {what}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

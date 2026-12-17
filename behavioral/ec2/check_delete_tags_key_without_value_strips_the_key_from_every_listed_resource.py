"""delete-tags-key-without-value-strips-the-key-from-every-listed-resource."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-key-without-value-strips-the-key-from-every-listed-resource"
GROUP = "tagging"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC, waiting out a security group delete that has not settled yet."""
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _tag_map(ec2, resource_ids: list[str]) -> dict[str, dict[str, str]]:
    """Every tag DescribeTags lists for the given resources, as {resource: {key: value}}."""
    found: dict[str, dict[str, str]] = {rid: {} for rid in resource_ids}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": resource_ids}]
    )
    for page in pages:
        for t in page["Tags"]:
            found.setdefault(t["ResourceId"], {})[t["Key"]] = t["Value"]
    return found


def _settle(ec2, resource_ids, want, budget_s=90.0):
    """Poll DescribeTags until it shows exactly ``want``; raise quoting the last view."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(ec2, resource_ids)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeTags never converged: wanted {want!r}, last saw {seen!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags naming only a key removes that key from every listed resource, whatever value
    each holds (a word, another word, the empty string), and leaves their other tags in place.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dtk-")
    mark = {"Key": "sim2real", "Value": label}

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [mark, {"Key": "Name", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: _drop_vpc(ec2, v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    group_ids = []
    for suffix in ("a", "b"):
        gid = ec2.create_security_group(
            GroupName=f"{label}-{suffix}",
            Description="sim2real tag deletion subject",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": [mark]}],
        )["GroupId"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
        )
        assert re.fullmatch(r"sg-[0-9a-f]{8,17}", gid), f"CreateSecurityGroup returned GroupId {gid!r}"
        group_ids.append(gid)

    subjects = [vpc_id, *group_ids]
    shared_key = "tier"
    values = {vpc_id: "gold", group_ids[0]: "silver", group_ids[1]: ""}
    for rid, value in values.items():
        ec2.create_tags(
            Resources=[rid],
            Tags=[{"Key": shared_key, "Value": value}, {"Key": "owner", "Value": f"team-{value or 'none'}"}],
        )

    before = {
        vpc_id: {"sim2real": label, "Name": label, shared_key: "gold", "owner": "team-gold"},
        group_ids[0]: {"sim2real": label, shared_key: "silver", "owner": "team-silver"},
        group_ids[1]: {"sim2real": label, shared_key: "", "owner": "team-none"},
    }
    _settle(ec2, subjects, before)

    resp = ec2.delete_tags(Resources=subjects, Tags=[{"Key": shared_key}])
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, f"DeleteTags answered {resp!r}"

    after = {rid: {k: v for k, v in kv.items() if k != shared_key} for rid, kv in before.items()}
    seen = _settle(ec2, subjects, after)
    for rid in subjects:
        assert shared_key not in seen[rid], (
            f"{shared_key!r} survived a key-only DeleteTags on one resource: {seen[rid]!r}"
        )

    def resource_view():
        view = {
            g["GroupId"]: sorted(t["Key"] for t in g.get("Tags", []))
            for g in ec2.describe_security_groups(GroupIds=group_ids)["SecurityGroups"]
        }
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        view[vpc_id] = sorted(t["Key"] for t in vpc.get("Tags", []))
        return view

    want_keys = {
        vpc_id: ["Name", "owner", "sim2real"],
        group_ids[0]: ["owner", "sim2real"],
        group_ids[1]: ["owner", "sim2real"],
    }
    deadline = time.monotonic() + 60
    view = resource_view()
    while view != want_keys and time.monotonic() < deadline:
        time.sleep(2)
        view = resource_view()
    assert view == want_keys, (
        f"the resources' own Describe calls show tag keys {view!r}, expected {want_keys!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

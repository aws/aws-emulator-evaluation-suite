"""list-infrastructure-configurations-single-item-pages-add-up-to-the-unpaged-list."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-infrastructure-configurations-single-item-pages-add-up-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

# Codes Image Builder answers while a just-created IAM role or instance profile propagates.
_NOT_YET_VISIBLE = ("InvalidParameterValueException", "InvalidRequestException")


def _gone(undo, *missing_codes):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _run


def _build_profile(ctx) -> str:
    """An instance profile whose role EC2 may assume; nothing is ever launched with it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ibic-prof-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    marker = [{"Key": "sim2real", "Value": CHECK}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=marker)
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=marker)
    ctx.on_cleanup(_gone(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _gone(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
              "NoSuchEntity")
    )
    return name


def _create(ctx, ib, name: str, profile: str) -> str:
    # The new instance profile is visible to Image Builder only after IAM propagates it.
    for attempt in range(10):
        try:
            arn = ib.create_infrastructure_configuration(
                name=name,
                instanceProfileName=profile,
                clientToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )["infrastructureConfigurationArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET_VISIBLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone(lambda a=arn: ib.delete_infrastructure_configuration(infrastructureConfigurationArn=a),
              "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:"
        rf"infrastructure-configuration/{re.escape(name.lower())}",
        arn,
    ), f"infrastructure configuration ARN has an unexpected form: {arn!r}"
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListInfrastructureConfigurations paged one item at a time returns each configuration the
    filter matches exactly once, and the pages together equal the unpaged answer.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_ListInfrastructureConfigurations.html
    """
    ib = ctx.client("imagebuilder")
    profile = _build_profile(ctx)
    names = [ctx.unique_name(f"sim2real-ibic-{i}-") for i in range(3)]
    made = {_create(ctx, ib, n, profile) for n in names}
    assert len(made) == 3, f"three creates returned {len(made)} distinct ARNs"
    scope = [{"name": "name", "values": names}]

    # A fresh configuration may reach the listing a moment after its create returns.
    deadline = time.monotonic() + 60
    while True:
        unpaged = [
            c["arn"]
            for c in ib.list_infrastructure_configurations(filters=scope)["infrastructureConfigurationSummaryList"]
        ]
        if set(unpaged) == made or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(unpaged) == sorted(made), (
        f"the unpaged, name-filtered listing returned {sorted(unpaged)!r}, expected {sorted(made)!r}"
    )

    paged, sizes, token = [], [], None
    for _ in range(10):
        request = {"filters": scope, "maxResults": 1}
        if token:
            request["nextToken"] = token
        page = ib.list_infrastructure_configurations(**request)
        items = page["infrastructureConfigurationSummaryList"]
        sizes.append(len(items))
        paged.extend(c["arn"] for c in items)
        token = page.get("nextToken")
        if not token:
            break
    assert token is None, f"the listing still offered a nextToken after {len(sizes)} single-item pages"
    assert max(sizes) == 1, f"pages requested with maxResults=1 held {sizes!r} items"
    assert len(paged) == len(set(paged)), f"a configuration appeared on more than one page: {paged!r}"
    assert sorted(paged) == sorted(unpaged), (
        f"single-item pages returned {sorted(paged)!r}, the unpaged listing {sorted(unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

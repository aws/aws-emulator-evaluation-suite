"""launch-template-client-token-reused-with-other-data-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-client-token-reused-with-other-data-rejected"
GROUP = "launch-template-idempotency"
SERVICES = ["ec2"]

_LT_ID = r"lt-[0-9a-f]{8,17}"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _until(ctx, read, done, what, want_s=60.0):
    """Re-reads until ``done(value)`` within the check's remaining time; raises naming ``what``."""
    left = ctx.time_left()
    budget_s = want_s if left is None else max(5.0, min(want_s, left - 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _templates_with_prefix(ec2, prefix):
    """Every (name, id) pair listed under the prefix, duplicates kept, sorted by name then id."""
    found = []
    for page in ec2.get_paginator("describe_launch_templates").paginate(
        Filters=[{"Name": "launch-template-name", "Values": [prefix + "*"]}]
    ):
        found.extend((t["LaunchTemplateName"], t["LaunchTemplateId"]) for t in page["LaunchTemplates"])
    return sorted(found)


def _versions(ec2, lt_id):
    found = []
    for page in ec2.get_paginator("describe_launch_template_versions").paginate(LaunchTemplateId=lt_id):
        found.extend((v["VersionNumber"], v["LaunchTemplateData"].get("InstanceType"))
                     for v in page["LaunchTemplateVersions"])
    return found


def _tagspec(name):
    return [{"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": name}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client token CreateLaunchTemplate already used is refused with IdempotentParameterMismatch
    when the replay changes the template data, and no second template or version appears.
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-lt-tok-")
    token = ctx.unique_name("tok-")
    data = {"InstanceType": "t3.micro"}

    first = ec2.create_launch_template(
        LaunchTemplateName=base, ClientToken=token, LaunchTemplateData=data,
        TagSpecifications=_tagspec(base),
    )["LaunchTemplate"]
    lt_id = first["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(_LT_ID, lt_id), (
        f"the create returned a template id of length {len(lt_id)} that is not lt- shaped"
    )

    changed = {"InstanceType": "t3.small"}
    got = _refusal(lambda: ec2.create_launch_template(
        LaunchTemplateName=base, ClientToken=token, LaunchTemplateData=changed,
        TagSpecifications=_tagspec(base),
    ))
    assert got == (
        "IdempotentParameterMismatch",
        "Client token already used before.",
    ), f"the reused token with other data answered {got!r}"

    versions = _until(ctx, lambda: _versions(ec2, lt_id), bool, "the template's versions listed")
    assert versions == [(1, "t3.micro")], f"after the refusal the template holds {versions!r}"

    # The same data under a fresh token is accepted: only the token reuse was refused.
    sibling = base + "-b"
    other = ec2.create_launch_template(
        LaunchTemplateName=sibling, ClientToken=ctx.unique_name("tok-"),
        LaunchTemplateData=changed, TagSpecifications=_tagspec(sibling),
    )["LaunchTemplate"]
    other_id = other["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=other_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(_LT_ID, other_id), (
        f"the fresh-token create returned a template id of length {len(other_id)} that is not lt- shaped"
    )
    assert other_id != lt_id, "a fresh token returned the first template"
    listed = _until(ctx, lambda: _templates_with_prefix(ec2, base),
                    lambda got: {lt_id, other_id} <= {tid for _, tid in got},
                    "both templates listed under the prefix")
    assert listed == [(base, lt_id), (sibling, other_id)], (
        f"the prefix lists {len(listed)} template(s), names {[n == base for n, _ in listed]!r} "
        "against the first template's name; expected the first and the sibling once each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

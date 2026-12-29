"""tagging-api-tags-and-untags-reach-sagemaker-list-tags."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tagging-api-tags-and-untags-reach-sagemaker-list-tags"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "sagemaker"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, read, ok, what: str, want_s: float = 90.0):
    """Poll ``read()`` until ``ok`` holds for its result; raise with the last read when time runs out."""
    left = ctx.time_left()
    budget = want_s if left is None else max(5.0, min(want_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not settle in {budget:.0f}s; last read {got!r}")
        time.sleep(2.0)


def _sagemaker_tags(sm, arn: str) -> dict:
    found = {}
    for page in sm.get_paginator("list_tags").paginate(ResourceArn=arn):
        found.update({t["Key"]: t["Value"] for t in page["Tags"]})
    return found


def _tagged_arns(rgt, key: str, value: str) -> set:
    arns = set()
    pages = rgt.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": key, "Values": [value]}],
        ResourceTypeFilters=["sagemaker:experiment"],
    )
    for page in pages:
        arns.update(m["ResourceARN"] for m in page["ResourceTagMappingList"])
    return arns


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags written through the Resource Groups Tagging API on a SageMaker experiment show in
    SageMaker ListTags and in a tag-filtered GetResources; UntagResources removes only the named key
    there, and the experiment stays listed under the tag it kept.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    sm = ctx.client("sagemaker")
    rgt = ctx.client("resourcegroupstaggingapi")
    name = ctx.unique_name("sim2real-xsvc-rgtx-").lower()
    arn = sm.create_experiment(
        ExperimentName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["ExperimentArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_experiment(ExperimentName=name),
                             "ResourceNotFound"))
    partition = arn.split(":")[1]
    assert arn == f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:experiment/{name}", (
        f"CreateExperiment answered {arn!r}"
    )

    key = "sim2real-stage"
    value = f"v-{secrets.token_hex(4)}"
    team = f"t-{secrets.token_hex(4)}"
    out = rgt.tag_resources(ResourceARNList=[arn], Tags={key: value, "team": team})
    assert out["FailedResourcesMap"] == {}, f"TagResources reported {out['FailedResourcesMap']!r}"

    want = {"sim2real": CHECK, key: value, "team": team}
    held = _settle(ctx, lambda: _sagemaker_tags(sm, arn), lambda t: t == want,
                   "SageMaker ListTags after TagResources")
    assert held == want, f"ListTags held {held!r}"
    listed = _settle(ctx, lambda: _tagged_arns(rgt, key, value), lambda a: arn in a,
                     "GetResources by the new tag")
    assert listed == {arn}, f"GetResources for the run's own tag value listed {sorted(listed)!r}"

    out = rgt.untag_resources(ResourceARNList=[arn], TagKeys=[key])
    assert out["FailedResourcesMap"] == {}, f"UntagResources reported {out['FailedResourcesMap']!r}"
    left = _settle(ctx, lambda: _sagemaker_tags(sm, arn),
                   lambda t: t == {"sim2real": CHECK, "team": team},
                   "SageMaker ListTags after UntagResources")
    assert key not in left, f"the removed key is still on the experiment: {left!r}"
    gone = _settle(ctx, lambda: _tagged_arns(rgt, key, value), lambda a: arn not in a,
                   "GetResources after UntagResources")
    assert arn not in gone, f"GetResources still lists the experiment under the removed tag: {gone!r}"
    kept = _settle(ctx, lambda: _tagged_arns(rgt, "team", team), lambda a: arn in a,
                   "GetResources by the kept tag after UntagResources")
    assert kept == {arn}, f"GetResources for the run's kept tag value listed {sorted(kept)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

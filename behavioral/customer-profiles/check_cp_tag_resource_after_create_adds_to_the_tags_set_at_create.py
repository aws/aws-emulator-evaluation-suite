"""cp-tag-resource-after-create-adds-to-the-tags-set-at-create."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-tag-resource-after-create-adds-to-the-tags-set-at-create"
GROUP = "domain-config"
SERVICES = ["customer-profiles"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource after create UNIONS with the tags set at create, and UntagResource removes
    only the key it names — both readable through GetDomain as well as ListTagsForResource, the
    two surfaces that must share one store since TagResource's own response carries no tags.
    """
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    cp.create_domain(DomainName=name, DefaultExpirationDays=366, Tags={"sim2real": "behav-cp"})
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))

    account = ctx.client("sts").get_caller_identity()["Account"]
    arn = f"arn:aws:profile:{ctx.region}:{account}:domains/{name}"

    cp.tag_resource(resourceArn=arn, tags={"stage": "probe"})
    both = {"sim2real": "behav-cp", "stage": "probe"}
    assert cp.list_tags_for_resource(resourceArn=arn)["tags"] == both, (
        f"after TagResource, ListTagsForResource reports "
        f"{cp.list_tags_for_resource(resourceArn=arn)['tags']!r}, expected the union {both!r}"
    )
    assert cp.get_domain(DomainName=name)["Tags"] == both, (
        f"GetDomain reports Tags {cp.get_domain(DomainName=name)['Tags']!r}, expected the union "
        f"{both!r} — the tagging API and the domain view must read one store"
    )

    cp.untag_resource(resourceArn=arn, tagKeys=["stage"])
    left = cp.list_tags_for_resource(resourceArn=arn)["tags"]
    assert left == {"sim2real": "behav-cp"}, (
        f"after untagging only 'stage', the tags are {left!r}; the create-time tag must survive"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

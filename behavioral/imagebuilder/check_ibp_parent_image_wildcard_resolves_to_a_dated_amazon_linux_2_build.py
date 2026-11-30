"""ibp-parent-image-wildcard-resolves-to-a-dated-amazon-linux-2-build."""

from __future__ import annotations



from behavioral_harness import tags

CHECK = "ibp-parent-image-wildcard-resolves-to-a-dated-amazon-linux-2-build"
GROUP = "aws-managed-images"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetImage on the AWS-owned parent amazon-linux-2-x86/x.x.x resolves the wildcard to a concrete
    dated build: an ARN whose version is not x.x.x, name 'Amazon Linux 2 x86', osVersion 'Amazon
    Linux 2', type AMI, state AVAILABLE, and an output AMI in the caller's region.
    """
    ib = ctx.client("imagebuilder")
    img = ib.get_image(imageBuildVersionArn=_parent(ctx))["image"]
    prefix = f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/"
    assert img["arn"].startswith(prefix), f"resolved ARN {img['arn']!r}"
    version = img["arn"][len(prefix):]
    assert "x" not in version and version.count("/") == 1, (
        f"the wildcard was not resolved to a dated build: {version!r}")
    got = {k: img.get(k) for k in ("name", "osVersion", "type", "platform")}
    want = {"name": "Amazon Linux 2 x86", "osVersion": "Amazon Linux 2", "type": "AMI",
            "platform": "Linux"}
    assert got == want, f"resolved image {got!r}, expected {want!r}"
    assert img["state"]["status"] == "AVAILABLE", f"state {img['state']!r}"
    amis = (img.get("outputResources") or {}).get("amis") or []
    assert [a["region"] for a in amis] == [ctx.region], (
        f"output AMIs by region {[a['region'] for a in amis]!r}, expected [{ctx.region!r}]")
    assert amis[0]["image"].startswith("ami-"), f"output AMI id {amis[0]['image']!r}"


def _parent(ctx) -> str:
    return f"arn:aws:imagebuilder:{ctx.region}:aws:image/amazon-linux-2-x86/x.x.x"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

"""windows-latest-path-children-name-windows-images-ec2-describes-in-region."""
from __future__ import annotations

import json
import re

from behavioral_harness import tags

CHECK = "windows-latest-path-children-name-windows-images-ec2-describes-in-region"
GROUP = "public-parameters"
SERVICES = ["ec2", "ssm"]

_ROOT = "/aws/service/ami-windows-latest"
_AMI = re.compile(r"^ami-[0-9a-f]{8,17}$")
_IMAGE_BATCH = 100


def _walk(ssm, ctx, recursive):
    """Every parameter under the Windows root, paged until the token is gone."""
    found, token = {}, None
    while True:
        left = ctx.time_left()
        left = 900.0 if left is None else left
        assert left > 30, f"time ran out paging {_ROOT} after {len(found)} parameters"
        kwargs = {"Path": _ROOT, "Recursive": recursive, "MaxResults": 10}
        if token:
            kwargs["NextToken"] = token
        page = ssm.get_parameters_by_path(**kwargs)
        for p in page["Parameters"]:
            found[p["Name"]] = p
        token = page.get("NextToken")
        if not token:
            return found


def _image_ref(param):
    """The (image id, image name or None) a Windows parameter value names."""
    value = param["Value"]
    if value.startswith("{"):
        doc = json.loads(value)
        return doc["image_id"], doc["image_name"]
    return value, None


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A one-level read of the Windows AMI path names only its direct children, each a public
    Amazon-owned image that EC2 in the same Region describes; Windows Server names are windows.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-public-parameters-ami.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")

    direct = _walk(ssm, ctx, recursive=False)
    assert direct, f"GetParametersByPath on {_ROOT} returned no parameter"
    deep = _walk(ssm, ctx, recursive=True)

    prefix = _ROOT + "/"
    nested = sorted(n for n in direct if "/" in n[len(prefix):] or not n.startswith(prefix))
    assert not nested, f"a one-level read returned names off the first level: {nested[:5]!r}"
    one_level = {n for n in deep if n.startswith(prefix) and "/" not in n[len(prefix):]}
    assert set(direct) == one_level, (
        f"the one-level read and the first level of the recursive read differ: only one-level "
        f"{sorted(set(direct) - one_level)[:5]!r}, only recursive {sorted(one_level - set(direct))[:5]!r}"
    )
    assert len(deep) > len(direct), (
        f"the recursive read found {len(deep)} names, no more than the {len(direct)} direct children"
    )

    refs = {}
    for name, param in direct.items():
        assert param["Type"] == "String", f"{name} has Type {param['Type']!r}, expected 'String'"
        assert param["ARN"].endswith(f":ssm:{ctx.region}::parameter{name}"), (
            f"{name} carries ARN {param['ARN']!r}, not one of this Region with no account"
        )
        image_id, image_name = _image_ref(param)
        assert _AMI.match(image_id), f"{name} names {image_id!r}, which is not an image id"
        refs[name] = (image_id, image_name)

    wanted = sorted({image_id for image_id, _ in refs.values()})
    images = {}
    for start in range(0, len(wanted), _IMAGE_BATCH):
        batch = wanted[start:start + _IMAGE_BATCH]
        for img in ec2.describe_images(ImageIds=batch)["Images"]:
            images[img["ImageId"]] = img
    missing = sorted(set(wanted) - set(images))
    assert not missing, f"EC2 in {ctx.region} does not describe {len(missing)} image(s): {missing[:5]!r}"

    windows_named = 0
    for name, (image_id, image_name) in sorted(refs.items()):
        img = images[image_id]
        assert img["ImageOwnerAlias"] == "amazon", (
            f"{name} names an image owned by {img.get('ImageOwnerAlias')!r}, expected 'amazon'"
        )
        assert img["Public"] is True, f"{name} names an image that is not public: {img['Public']!r}"
        assert img["State"] == "available", f"{name} names an image in state {img['State']!r}"
        if image_name is not None:
            assert img["Name"] == image_name, (
                f"{name} describes image name {image_name!r}, EC2 names it {img['Name']!r}"
            )
        if "Windows_Server" in name:
            windows_named += 1
            assert img.get("Platform") == "windows", (
                f"{name} names image {img['Name']!r} with Platform {img.get('Platform')!r}"
            )
    assert windows_named > 0, f"no child of {_ROOT} names a Windows Server image: {sorted(refs)[:5]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

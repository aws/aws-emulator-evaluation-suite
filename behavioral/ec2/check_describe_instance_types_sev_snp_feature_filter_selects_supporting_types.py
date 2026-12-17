"""describe-instance-types-sev-snp-feature-filter-selects-supporting-types."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-instance-types-sev-snp-feature-filter-selects-supporting-types"
GROUP = "instance-type-filters"
SERVICES = ["ec2"]

_FEATURE = "amd-sev-snp"
_FILTER = "processor-info.supported-features"
# Types the guide lists as supporting AMD SEV-SNP, beside AMD, Intel and Graviton types that do not.
_SUPPORTING = {"m6a.large", "c6a.large", "r6a.large"}
_OTHERS = {"m5a.large", "m5.large", "t3.micro", "m6g.large"}


def _names(ec2, **kw) -> dict:
    """Instance type name to its ProcessorInfo, over every page of the answer."""
    out = {}
    for page in ec2.get_paginator("describe_instance_types").paginate(**kw):
        for t in page["InstanceTypes"]:
            out[t["InstanceType"]] = t["ProcessorInfo"]
    return out


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The processor-info.supported-features filter with amd-sev-snp keeps exactly the requested types
    whose ProcessorInfo lists the feature, and as a case-sensitive filter it matches nothing in upper case.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/snp-find-instance-types.html
    """
    ec2 = ctx.client("ec2")
    asked = sorted(_SUPPORTING | _OTHERS)

    unfiltered = _names(ec2, InstanceTypes=asked)
    assert set(unfiltered) == set(asked), f"DescribeInstanceTypes answered {sorted(unfiltered)!r} for {asked!r}"
    derived = {name for name, info in unfiltered.items() if _FEATURE in (info.get("SupportedFeatures") or [])}
    assert derived == _SUPPORTING, (
        f"the types whose ProcessorInfo lists {_FEATURE!r} are {sorted(derived)!r}, expected {sorted(_SUPPORTING)!r}"
    )

    filtered = _names(ec2, InstanceTypes=asked, Filters=[{"Name": _FILTER, "Values": [_FEATURE]}])
    assert set(filtered) == derived, (
        f"the {_FILTER}={_FEATURE} filter kept {sorted(filtered)!r}, expected the supporting types {sorted(derived)!r}"
    )
    for name, info in filtered.items():
        assert _FEATURE in info["SupportedFeatures"], f"{name} passed the filter without listing {_FEATURE!r}: {info!r}"

    upper = _names(ec2, InstanceTypes=asked, Filters=[{"Name": _FILTER, "Values": [_FEATURE.upper()]}])
    assert upper == {}, f"the case-sensitive filter matched {sorted(upper)!r} for {_FEATURE.upper()!r}"

    wide = _names(ec2, Filters=[{"Name": _FILTER, "Values": [_FEATURE]}])
    assert _SUPPORTING <= set(wide), (
        f"an unscoped {_FEATURE} filter omits {sorted(_SUPPORTING - set(wide))!r} of the supporting types"
    )
    assert not (_OTHERS & set(wide)), f"an unscoped {_FEATURE} filter kept {sorted(_OTHERS & set(wide))!r}"
    unsupported = sorted(n for n, i in wide.items() if _FEATURE not in (i.get("SupportedFeatures") or []))
    assert unsupported == [], f"the unscoped filter kept types not listing {_FEATURE!r}: {unsupported!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

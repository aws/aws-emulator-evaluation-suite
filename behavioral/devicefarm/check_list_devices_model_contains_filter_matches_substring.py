"""list-devices-model-contains-filter-matches-substring."""
from __future__ import annotations

from collections import Counter

from behavioral_harness import tags

CHECK = "list-devices-model-contains-filter-matches-substring"
GROUP = "device-filters"
SERVICES = ["devicefarm"]


def _devices(df, filters=None) -> dict[str, str]:
    """ARN -> model of every device ListDevices returns for ``filters``."""
    kwargs = {"filters": filters} if filters is not None else {}
    return {d["arn"]: d["model"]
            for page in df.get_paginator("list_devices").paginate(**kwargs)
            for d in page["devices"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A MODEL filter with CONTAINS selects every device whose model holds the value as a substring,
    and only those; EQUALS on one full model it matched selects exactly that model's devices, a
    strict subset of the CONTAINS result.
    """
    df = ctx.client("devicefarm")
    every = _devices(df)
    assert every, "ListDevices with no filter returned no devices"

    # The word shared by the most distinct models, so CONTAINS has to match more than one model.
    words = Counter(w for m in set(every.values()) for w in set(m.split()) if len(w) >= 4)
    token, spread = min(words.items(), key=lambda kv: (-kv[1], kv[0]))
    assert spread >= 2, f"no word of four or more letters is shared by two models: {words.most_common(3)!r}"

    expected = {arn for arn, model in every.items() if token in model}
    contains = _devices(df, [{"attribute": "MODEL", "operator": "CONTAINS", "values": [token]}])
    assert set(contains) == expected, (
        f"MODEL CONTAINS {token!r} returned {len(contains)} devices; the substring matches "
        f"{len(expected)}: extra={sorted(set(contains.values()) - set(every[a] for a in expected))!r}, "
        f"missing={sorted({every[a] for a in expected - set(contains)})!r}"
    )
    assert len(set(contains.values())) >= 2, (
        f"MODEL CONTAINS {token!r} matched models {sorted(set(contains.values()))!r}, expected several"
    )

    model = sorted(m for m in set(contains.values()) if m != token)[0]
    exact = _devices(df, [{"attribute": "MODEL", "operator": "EQUALS", "values": [model]}])
    assert set(exact) == {arn for arn, m in every.items() if m == model}, (
        f"MODEL EQUALS {model!r} returned models {sorted(set(exact.values()))!r}"
    )
    assert set(exact) < set(contains), (
        f"MODEL EQUALS {model!r} ({len(exact)} devices) is not a strict subset of "
        f"MODEL CONTAINS {token!r} ({len(contains)} devices)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

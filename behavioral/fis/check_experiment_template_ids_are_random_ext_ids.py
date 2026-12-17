"""experiment-template-ids-are-random-ext-ids."""
from __future__ import annotations

import json
import os
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "experiment-template-ids-are-random-ext-ids"
GROUP = "template"
SERVICES = ["fis"]

_ID_SHAPE = re.compile(r"EXT[A-Za-z0-9]{12,14}")
_DIGITS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_MINTED = 4
_MAX_SHARED_LEAD = 6
_MIN_DISTANCE = 62**6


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


def _as_number(suffix: str) -> int:
    """The id suffix read as a base-62 numeral, so a counter in any common alphabet shows as +1."""
    value = 0
    for ch in suffix:
        value = value * 62 + _DIGITS.index(ch)
    return value


def _own_role(ctx, iam) -> str:
    """A role only the fault injection service may assume; a wait action needs no permissions."""
    name = ctx.unique_name("sim2real-fis-idrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "fis.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _new_template(ctx, fis, role_arn: str, label: str) -> str:
    """Create a one-action wait template with no targets and no stop condition; return its id."""
    made = fis.create_experiment_template(
        clientToken=ctx.unique_name(f"sim2real-fis-{label}-"),
        description=f"wait-only template {label}",
        roleArn=role_arn,
        stopConditions=[{"source": "none"}],
        targets={},
        actions={"pause": {"actionId": "aws:fis:wait", "parameters": {"duration": "PT1M"}}},
        tags={"sim2real": CHECK},
    )["experimentTemplate"]
    tid = made["id"]
    ctx.on_cleanup(_teardown(
        lambda t=tid: fis.delete_experiment_template(id=t), "ResourceNotFoundException"
    ))
    assert isinstance(tid, str) and _ID_SHAPE.fullmatch(tid), (
        f"template {label} id {tid!r} is not EXT followed by 12 to 14 characters of [A-Za-z0-9]"
    )
    assert re.search(r"[A-Za-z]", tid[3:]), (
        f"template {label} id {tid!r} has only digits after EXT"
    )
    arn_shape = rf"arn:aws[a-z-]*:fis:{re.escape(ctx.region)}:{ctx.account}:experiment-template/{tid}"
    assert re.fullmatch(arn_shape, made["arn"]), (
        f"template {label} arn {made['arn']!r} does not name experiment-template/<its id>"
    )
    return tid


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateExperimentTemplate mints a random id: EXT plus 12-14 alphanumerics with a letter.
    Consecutive creates never share an id, a leading run or a counter step; Get answers by each.
    """
    iam = ctx.client("iam")
    fis = ctx.client("fis")
    role_arn = _own_role(ctx, iam)

    labels = [f"n{i}" for i in range(_MINTED)]
    ids = [_new_template(ctx, fis, role_arn, label) for label in labels]

    assert len(set(ids)) == _MINTED, f"{_MINTED} creates returned repeated ids {ids!r}"
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            shared = len(os.path.commonprefix([a[3:], b[3:]]))
            assert shared <= _MAX_SHARED_LEAD, (
                f"ids {a!r} and {b!r} share {shared} leading characters after EXT; "
                "a counter in any alphabet keeps all but its last characters"
            )
            distance = abs(_as_number(b[3:]) - _as_number(a[3:]))
            assert distance >= _MIN_DISTANCE, (
                f"ids {a!r} and {b!r} are {distance} apart as base-62 numerals; ids must not count"
            )
    steps = [_as_number(b[3:]) - _as_number(a[3:]) for a, b in zip(ids, ids[1:])]
    assert len(set(steps)) == len(steps), (
        f"ids {ids!r} repeat a base-62 step between consecutive creates; ids must not count"
    )

    for label, tid in zip(labels, ids):
        got = fis.get_experiment_template(id=tid)["experimentTemplate"]
        assert got["id"] == tid, f"GetExperimentTemplate for the {label} id returned id {got['id']!r}"
        assert got["description"] == f"wait-only template {label}", (
            f"GetExperimentTemplate for the {label} id returned description {got['description']!r}"
        )
        assert got["roleArn"] == role_arn, (
            f"GetExperimentTemplate for the {label} id returned a different roleArn "
            f"({len(got['roleArn'])} chars, expected {len(role_arn)})"
        )
        assert got["targets"] == {}, f"the {label} template gained targets {got['targets']!r}"
        assert list(got["actions"]) == ["pause"], (
            f"the {label} template has actions {sorted(got['actions'])!r}, expected ['pause']"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

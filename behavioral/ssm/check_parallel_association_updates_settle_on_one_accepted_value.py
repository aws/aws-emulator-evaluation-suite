"""parallel-association-updates-settle-on-one-accepted-value."""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-association-updates-settle-on-one-accepted-value"
GROUP = "state-manager"
SERVICES = ["ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_WRITERS = 5
_SETTLE_WAIT_S = 60


def _cleanup(fn, *missing: str):
    """Cleanup for ``fn``; only ``missing`` codes count as already deleted."""

    def apply() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return apply


def _settles(ssm, association_id: str, allowed: set, wait_s: float = _SETTLE_WAIT_S) -> None:
    """Poll DescribeAssociation until its MaxConcurrency is one of ``allowed``."""
    deadline = time.monotonic() + wait_s
    while True:
        seen = ssm.describe_association(AssociationId=association_id)["AssociationDescription"]
        if seen.get("MaxConcurrency") in allowed:
            return
        assert time.monotonic() < deadline, (
            f"MaxConcurrency read {seen.get('MaxConcurrency')!r}, not one of {sorted(allowed)!r}")
        time.sleep(2)


def _first_run_done(ssm, association_id: str, wait_s: float) -> None:
    """Poll until the new association's first run reads Success; a Failed run fails the check."""
    deadline = time.monotonic() + wait_s
    while True:
        overview = ssm.describe_association(
            AssociationId=association_id)["AssociationDescription"].get("Overview", {})
        if overview.get("Status") == "Success":
            return
        assert overview.get("Status") != "Failed", f"the association's first run failed: {overview!r}"
        assert time.monotonic() < deadline, f"the association's first run never ended: {overview!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "plane:control")
def run(ctx) -> None:
    """Of concurrent UpdateAssociation calls on one association at least one applies, and the
    association settles on a value an applied call echoed, never on a refused call's value."""
    ssm = ctx.client("ssm")
    document = ctx.unique_name("sim2real-behav-par-doc-")
    body = {"schemaVersion": "2.2", "description": "Prints a line.", "mainSteps": [
        {"action": "aws:runShellScript", "name": "emit", "inputs": {"runCommand": ["echo par"]}}]}
    ssm.create_document(Name=document, Content=json.dumps(body), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_cleanup(lambda: ssm.delete_document(Name=document, Force=True),
                            "InvalidDocument"))

    # Targets a tag no node carries, so no update makes the association run anywhere.
    targets = [{"Key": "tag:sim2real-target", "Values": [ctx.unique_name("sim2real-none-")]}]
    created = ssm.create_association(Name=document, Targets=targets)["AssociationDescription"]
    association_id = created["AssociationId"]
    ctx.on_cleanup(_cleanup(lambda: ssm.delete_association(AssociationId=association_id),
                            "AssociationDoesNotExist"))
    assert _UUID.match(association_id), f"CreateAssociation returned id {association_id!r}"

    # An update sent while the first run is still being created can be acknowledged and lost.
    _first_run_done(ssm, association_id, _SETTLE_WAIT_S)

    def write(value: str):
        try:
            reply = ssm.update_association(AssociationId=association_id, MaxConcurrency=value)
        except ClientError:
            # A refusal is not guaranteed in any interleaving, so only its effect is graded below.
            return ("refused",)
        return ("applied", reply["AssociationDescription"].get("MaxConcurrency"))

    values = [str(n) for n in range(1, _WRITERS + 1)]
    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        outcomes = dict(zip(values, pool.map(write, values)))

    applied = {v for v, o in outcomes.items() if o[0] == "applied"}
    for value in applied:
        assert outcomes[value] == ("applied", value), f"update to {value!r} echoed {outcomes[value]!r}"
    assert applied, f"no concurrent update was applied: {outcomes!r}"

    _settles(ssm, association_id, applied)

    # Once the writers are done, a single update is applied.
    final = ssm.update_association(AssociationId=association_id, MaxConcurrency="9")
    assert final["AssociationDescription"].get("MaxConcurrency") == "9", (
        f"the serial update answered {final['AssociationDescription']!r}")
    _settles(ssm, association_id, {"9"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

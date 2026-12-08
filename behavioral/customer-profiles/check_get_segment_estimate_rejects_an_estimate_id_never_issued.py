"""get-segment-estimate-rejects-an-estimate-id-never-issued."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-segment-estimate-rejects-an-estimate-id-never-issued"
GROUP = "segment-estimates"
SERVICES = ["customer-profiles"]

_HEX = re.compile(r"^[0-9a-f]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, run_id: str) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, ``run_id`` masked as ``<id>`` in the message;
    a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], message.replace(run_id, "<id>")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _unissued_like(issued: str) -> str:
    """A hex id of the issued id's length that differs from it in every position."""
    return "".join("0" if c != "0" else "1" for c in issued)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetSegmentEstimate reads back an estimate the domain issued and refuses an id of the
    same form that the domain never issued, with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/customerprofiles/latest/APIReference/API_GetSegmentEstimate.html
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cpest-")
    cp.create_domain(
        DomainName=domain, DefaultExpirationDays=30, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    cp.create_profile(DomainName=domain, FirstName="John", LastName="Doe")

    query = {
        "Include": "ALL",
        "Groups": [
            {
                "Type": "ALL",
                "Dimensions": [
                    {
                        "ProfileAttributes": {
                            "LastName": {"DimensionType": "INCLUSIVE", "Values": ["Doe"]}
                        }
                    }
                ],
            }
        ],
    }
    issued = cp.create_segment_estimate(DomainName=domain, SegmentQuery=query)["EstimateId"]
    assert _HEX.match(issued), f"CreateSegmentEstimate returned EstimateId {issued!r}, not hex"

    deadline = time.monotonic() + max(60.0, ctx.time_left() / 3)
    while True:
        read = cp.get_segment_estimate(DomainName=domain, EstimateId=issued)
        if read.get("Status") == "SUCCEEDED":
            break
        assert read.get("Status") != "FAILED", f"the issued estimate failed: {read!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the issued estimate stayed {read.get('Status')!r}")
        time.sleep(2)
    assert read.get("EstimateId") == issued, (
        f"the issued estimate reads back as EstimateId {read.get('EstimateId')!r}"
    )

    never = _unissued_like(issued)
    got = _refusal(
        lambda: cp.get_segment_estimate(DomainName=domain, EstimateId=never), never
    )
    want = (
        "ResourceNotFoundException",
        "Unable to find estimateId or the estimate job has expired: <id>",
    )
    assert got == want, f"an unissued id was refused with {got!r}, expected {want!r}"

    again = cp.get_segment_estimate(DomainName=domain, EstimateId=issued)
    assert again.get("Status") == "SUCCEEDED" and again.get("EstimateId") == issued, (
        f"after the refusal, the issued estimate reads {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

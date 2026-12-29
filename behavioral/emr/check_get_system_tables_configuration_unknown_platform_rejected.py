"""get-system-tables-configuration-unknown-platform-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-system-tables-configuration-unknown-platform-rejected"
GROUP = "system-tables"
SERVICES = ["emr"]

NOT_A_PLATFORM = "EMR_LAMBDA"


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal call() raises; an answer instead is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, AWS answered {answer!r}")


def _modes(configurations: list) -> dict:
    return {c["Platform"]: c["SystemTables"]["Mode"] for c in configurations}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetSystemTablesConfiguration narrowed to a platform outside the enum is refused, while the
    same read narrowed to EMR_EC2 answers with that platform alone, as the unfiltered read shows it.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_GetSystemTablesConfiguration.html
    """
    emr = ctx.client("emr")

    everything = emr.get_system_tables_configuration()["Configurations"]
    listed = _modes(everything)
    assert "EMR_EC2" in listed and NOT_A_PLATFORM not in listed, (
        f"the unfiltered read must describe EMR_EC2 and no {NOT_A_PLATFORM}, got {everything!r}")
    assert set(listed.values()) <= {"ALL", "NONE"}, f"modes outside the enum: {listed!r}"

    # Positive control: the legal neighbour of the refused value.
    narrowed = emr.get_system_tables_configuration(Platform="EMR_EC2")["Configurations"]
    assert [c["Platform"] for c in narrowed] == ["EMR_EC2"], (
        f"a read narrowed to EMR_EC2 must describe only EMR_EC2, got {narrowed!r}")
    assert narrowed[0]["SystemTables"]["Mode"] == listed["EMR_EC2"], (
        f"the narrowed read says {narrowed[0]['SystemTables']!r}, the unfiltered one "
        f"{listed['EMR_EC2']!r}")

    got = _refused(lambda: emr.get_system_tables_configuration(Platform=NOT_A_PLATFORM))
    assert got == ("ValidationException", "Platform is not supported."), (
        f"a platform outside the enum must be refused as invalid, got {got!r}")

    again = _modes(emr.get_system_tables_configuration()["Configurations"])
    assert again == listed, f"the refused read changed the configuration: {listed!r} -> {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

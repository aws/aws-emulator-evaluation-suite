"""delete-parameters-eleven-names-rejected-and-none-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameters-eleven-names-rejected-and-none-deleted"
GROUP = "parameter-batch"
SERVICES = ["ssm"]


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {answer!r}")


def _drop(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _under(ssm, folder):
    """The set of parameter names GetParametersByPath returns beneath ``folder``."""
    pages = ssm.get_paginator("get_parameters_by_path").paginate(Path=folder, Recursive=True)
    return {p["Name"] for page in pages for p in page["Parameters"]}


def _until_under(ssm, folder, want):
    """Poll the subtree under ``folder`` until it is exactly ``want``; return it."""
    seen = set()
    for attempt in range(10):
        seen = _under(ssm, folder)
        if seen == want:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"{folder!r} never held exactly {sorted(want)!r}; last {sorted(seen)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """DeleteParameters refuses a Names list of 11 entries and deletes none of them, while a list
    of 10, its documented maximum, deletes exactly those 10 and leaves the eleventh readable.
    """
    ssm = ctx.client("ssm")
    folder = "/" + ctx.unique_name("sim2real-dp11-")
    names = [f"{folder}/n{i:02d}" for i in range(11)]

    for pname in names:
        ssm.put_parameter(
            Name=pname, Value=f"value-{pname[-2:]}", Type="String",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _drop(lambda n=pname: ssm.delete_parameter(Name=n), "ParameterNotFound")
        )
    _until_under(ssm, folder, set(names))

    code, message = _refusal(lambda: ssm.delete_parameters(Names=names))
    assert code == "ValidationException", f"an 11-name DeleteParameters was refused with {code!r}"
    assert message == (
        f"1 validation error detected: Value '[{', '.join(names)}]' at 'names' failed to satisfy "
        "constraint: Member must have length less than or equal to 10"
    ), f"an 11-name DeleteParameters was refused with message {message!r}"

    survivors = _under(ssm, folder)
    assert survivors == set(names), (
        f"the refused batch still removed {sorted(set(names) - survivors)!r}"
    )

    ten, last = names[:10], names[10]
    answer = ssm.delete_parameters(Names=ten)
    assert sorted(answer["DeletedParameters"]) == ten, (
        f"a 10-name batch reported deleted {answer['DeletedParameters']!r}"
    )
    assert answer["InvalidParameters"] == [], (
        f"a 10-name batch of live names reported invalid {answer['InvalidParameters']!r}"
    )

    _until_under(ssm, folder, {last})
    remaining = ssm.get_parameter(Name=last)["Parameter"]
    assert remaining["Value"] == "value-10", f"the eleventh parameter now reads {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

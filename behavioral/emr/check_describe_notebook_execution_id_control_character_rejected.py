"""describe-notebook-execution-id-control-character-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-notebook-execution-id-control-character-rejected"
GROUP = "validation"
SERVICES = ["emr"]


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeNotebookExecution refuses an id holding BEL (U+0007) or a tab as not valid, though
    the documented range admits the tab, while the same id with neither is looked up and not found.
    """
    emr = ctx.client("emr")
    stem = "ex-" + ctx.unique_name("sim2real").upper()

    for control in ("\u0007", "\t"):
        bad = f"{stem}{control}X"
        code, message = _refused(lambda nid=bad: emr.describe_notebook_execution(
            NotebookExecutionId=nid))
        assert code == "ValidationException", f"an id with {control!r} gave {code!r} {message!r}"
        assert message == f"notebookExecutionId '{bad}' is not valid.", (
            f"an id with {control!r} gave message {message!r}")

    plain = f"{stem}X"
    code, message = _refused(lambda: emr.describe_notebook_execution(NotebookExecutionId=plain))
    assert code == "InvalidRequestException", f"the printable id gave {code!r} {message!r}"
    # The text carries the request id of the call EMR makes behind this one.
    head = ("Execution does not exist (Service: AWSEditors; Status Code: 400; Error Code: "
            "InvalidRequestException; Request ID: ")
    tail = "; Proxy: null)"
    assert message.startswith(head) and message.endswith(tail), (
        f"the printable id gave message {message!r}")
    inner = message[len(head):-len(tail)]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", inner), (
        f"the embedded request id has the form {len(inner)} characters, not a UUID")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

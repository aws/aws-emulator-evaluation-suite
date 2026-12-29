"""create-instance-digit-led-identifier-rejected-alike-by-docdb-and-neptune."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-instance-digit-led-identifier-rejected-alike-by-docdb-and-neptune"
GROUP = "rejected"
SERVICES = ["docdb", "neptune"]

_LABEL = [{"Key": "sim2real", "Value": "docdb-neptune-instance-id"}]


def _forgiving(undo, *gone_codes: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` answers; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance refuses an identifier whose first character is a digit with the same
    InvalidParameterValue through DocumentDB and Neptune; the letter-led neighbour passes that
    rule and reaches the DBClusterNotFoundFault for the cluster it names, creating nothing.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/db-instance-add.html
    """
    doc = ctx.client("docdb")
    nep = ctx.client("neptune")
    no_cluster = ctx.unique_name("sim2real-xsvc-nocluster").lower()
    lost = ("DBClusterNotFoundFault",
            f"The source cluster could not be found or cannot be accessed: {no_cluster}")

    d_stem = ctx.unique_name("sim2real-xsvc-docdb-inst").lower()
    d_bad, d_good = "7" + d_stem, "q" + d_stem
    # only the well-formed name could ever exist; AWS refuses any call naming the other
    ctx.on_cleanup(_forgiving(lambda: doc.delete_db_instance(DBInstanceIdentifier=d_good),
                              "DBInstanceNotFound"))
    got = _refused(lambda: doc.create_db_instance(
        DBInstanceIdentifier=d_bad, DBInstanceClass="db.t3.medium", Engine="docdb",
        DBClusterIdentifier=no_cluster, Tags=_LABEL))
    assert got == ("InvalidParameterValue", f"Invalid database identifier:  {d_bad}"), (
        f"DocumentDB: a digit-led instance identifier answered {got!r}"
    )
    read = _refused(lambda: doc.describe_db_instances(DBInstanceIdentifier=d_bad))
    assert read == ("InvalidParameterValue", f"Invalid database identifier:  {d_bad}"), (
        f"DocumentDB: reading the digit-led identifier answered {read!r}"
    )
    got = _refused(lambda: doc.create_db_instance(
        DBInstanceIdentifier=d_good, DBInstanceClass="db.t3.medium", Engine="docdb",
        DBClusterIdentifier=no_cluster, Tags=_LABEL))
    assert got == lost, f"DocumentDB: the letter-led neighbour answered {got!r}"

    n_stem = ctx.unique_name("sim2real-xsvc-neptune-inst").lower()
    n_bad, n_good = "7" + n_stem, "q" + n_stem
    ctx.on_cleanup(_forgiving(lambda: nep.delete_db_instance(DBInstanceIdentifier=n_good,
                                                             SkipFinalSnapshot=True),
                              "DBInstanceNotFound"))
    got = _refused(lambda: nep.create_db_instance(
        DBInstanceIdentifier=n_bad, DBInstanceClass="db.t3.medium", Engine="neptune",
        DBClusterIdentifier=no_cluster, Tags=_LABEL))
    assert got == ("InvalidParameterValue", f"Invalid database identifier:  {n_bad}"), (
        f"Neptune: a digit-led instance identifier answered {got!r}"
    )
    read = _refused(lambda: nep.describe_db_instances(DBInstanceIdentifier=n_bad))
    assert read == ("InvalidParameterValue", f"Invalid database identifier:  {n_bad}"), (
        f"Neptune: reading the digit-led identifier answered {read!r}"
    )
    got = _refused(lambda: nep.create_db_instance(
        DBInstanceIdentifier=n_good, DBInstanceClass="db.t3.medium", Engine="neptune",
        DBClusterIdentifier=no_cluster, Tags=_LABEL))
    assert got == lost, f"Neptune: the letter-led neighbour answered {got!r}"

    # neither letter-led name was created, read through each API
    absent = _refused(lambda: nep.describe_db_instances(DBInstanceIdentifier=d_good))
    assert absent == ("DBInstanceNotFound", f"DBInstance {d_good} not found."), (
        f"Neptune reads the name DocumentDB refused to create as {absent!r}"
    )
    absent = _refused(lambda: doc.describe_db_instances(DBInstanceIdentifier=d_good))
    assert absent == ("DBInstanceNotFound", f"DBInstance {d_good} not found."), (
        f"DocumentDB reads the name it refused to create as {absent!r}"
    )
    absent = _refused(lambda: nep.describe_db_instances(DBInstanceIdentifier=n_good))
    assert absent == ("DBInstanceNotFound", f"DBInstance {n_good} not found."), (
        f"Neptune reads the name it refused to create as {absent!r}"
    )
    absent = _refused(lambda: doc.describe_db_instances(DBInstanceIdentifier=n_good))
    assert absent == ("DBInstanceNotFound", f"DBInstance {n_good} not found."), (
        f"DocumentDB reads the name Neptune refused to create as {absent!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""doctor's report helpers take the same arguments, so `(r.ok if c else r.warn)(area, msg, fix)` works.
Found by the cloud simulation: live mode with crown-jewel assets crashed doctor with a TypeError."""
from lodestar.onboarding import Report


def test_ok_and_warn_take_the_same_arguments():
    r = Report()
    for crown in (3, 0):
        (r.ok if crown else r.warn)("assets", "CMDB", "" if crown else "set criticality")
    assert [row[0] for row in r.rows] == ["PASS", "WARN"]

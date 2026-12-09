import pytest
from findbugs.cvss import CvssError, build_v31, explain_v31, parse_v40, score

CASES = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 8.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": 5.3,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.6,
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
}

@pytest.mark.parametrize("vector,expected", CASES.items())
def test_v31_reference_scores(vector, expected):
    assert score(vector).score == expected

def test_severity_bands():
    assert score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").severity.value == "critical"
    assert score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N").severity.value == "medium"

def test_invalid_vectors():
    for bad in ("", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "CVSS:3.1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "nonsense"):
        with pytest.raises(CvssError):
            score(bad)

def test_build_and_explain():
    v = build_v31(av="N", ac="L", pr="L", ui="N", s="U", c="H", i="N", a="N")
    assert score(v).score == 6.5
    assert any("Privileges Required" in line for line in explain_v31(v))

def test_v40_validation():
    v = "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    assert parse_v40(v)["AV"] == "L"
    with pytest.raises(CvssError):
        parse_v40("CVSS:4.0/AV:L")  # missing base metrics
    r = score(v)
    assert r.version == "4.0"  # scored if cvss installed, else validated with a note

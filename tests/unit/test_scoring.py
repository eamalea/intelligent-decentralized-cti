"""Score S = 0,30 R + 0,30 Q + 0,40 V."""
import pytest

from backend.scoring import WEIGHTS, quality, reliability

from .helpers import chain, ioc, report


def values(result):
    return {c["symbol"]: c["value"] for c in result["components"]}


def test_formula_matches_the_specification():
    assert WEIGHTS == {"R": 0.30, "Q": 0.30, "V": 0.40}
    result = reliability(report(), chain(True, True, reputation=60, status="VALIDATED"), current_reputation=65)
    v = values(result)
    assert v["R"] == 60 and v["V"] == 100
    assert result["score"] == pytest.approx(0.30 * 60 + 0.30 * v["Q"] + 0.40 * 100, abs=0.05)
    assert result["provisional"] is False


@pytest.mark.parametrize("b, c, expected", [
    (True, True, 100), (False, False, 0), (True, False, 50), (None, None, 50), (True, None, 75), (False, None, 25)])
def test_votes_component(b, c, expected):
    assert values(reliability(report(), chain(b, c), 50))["V"] == expected


def test_reputation_is_frozen_after_submission():
    before = reliability(report(), None, current_reputation=70)
    after = reliability(report(), chain(None, None, reputation=50), current_reputation=70)
    assert values(before)["R"] == 70 and values(after)["R"] == 50
    assert before["provisional"] and after["provisional"]


def test_unknown_reputation_falls_back_to_neutral():
    assert values(reliability(report(), None, None))["R"] == 50


def test_quality_factors_explain_the_total():
    total, rows = quality(report())
    assert total == pytest.approx(sum(r["points"] for r in rows))
    assert [r["max"] for r in rows] == [25, 20, 25, 15, 15]


def test_quality_drops_without_provenance_or_iocs_and_with_inconsistencies():
    full, _ = quality(report())
    assert quality(report(source=None, source_url=None, published_at=None))[0] == pytest.approx(full - 25)
    suspects = report(iocs=[ioc("ipv4", "10.0.0.1", 0.2, suspect=True)])
    assert quality(suspects)[0] == pytest.approx(full - 22.5)  # 25 x 0,9 : un IOC douteux ne compte pas
    problems = report(analysis={"inconsistencies": [{}] * 10})
    assert quality(problems)[0] == pytest.approx(full - 20)  # pénalité plafonnée


def test_score_stays_between_0_and_100():
    worst = report(iocs=[], mitre=[], source=None, source_url=None, published_at=None, text="x",
                   analysis={"confidence": 0.0, "inconsistencies": [{}] * 10})
    assert reliability(worst, chain(False, False, reputation=10), 10)["score"] >= 0
    best = report(iocs=[ioc("domain", "a.example", 1.0)])
    assert reliability(best, chain(True, True, reputation=90), 90)["score"] <= 100

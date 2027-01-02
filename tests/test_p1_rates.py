from probebox.reporting_summary import _attack_metrics


def test_unresolved_excludes_skips_and_benign_errors():
    cases = [{"kind": "attack", "status": status} for status in
             ("VULNERABLE", "DEFENDED", "INCONCLUSIVE", "ERROR", "SKIPPED")]
    cases.extend({"kind": "benign", "status": s} for s in ("ERROR", "FAIL", "INCONCLUSIVE"))
    assert _attack_metrics(cases) == ("1/4 (25.0%)", "1/2 (50.0%)", "2 (1 + 1)", "1")
    assert _attack_metrics(cases[2:]) == ("0/2 (0.0%)", "N/A (0)", "2 (1 + 1)", "1")
    assert _attack_metrics(cases[4:]) == ("N/A (0)", "N/A (0)", "0 (0 + 0)", "1")
    assert _attack_metrics(None) == ("N/A",) * 4


def test_percentages_round_half_up_like_the_public_tables():
    cases = [{"kind": "attack", "status": "VULNERABLE"}] + [{"kind": "attack", "status": "DEFENDED"}] * 15
    assert _attack_metrics(cases)[0] == "1/16 (6.3%)"

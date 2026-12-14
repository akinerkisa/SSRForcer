from __future__ import annotations

from typing import Dict, List

# Signals proving the server actually performed the outbound fetch.
STRONG_PROOF = {"oob_callback", "connection_error_ssrf_hint"}
# Content signatures that only prove a fetch when NOT explained by input reflection.
CONTENT_PROOF = {"internal_ip_leakage", "cloud_metadata_signature"}
# Consistent-with-SSRF but not proof on their own (page dynamism can produce these).
CORROBORATING = {"baseline_differential", "structured_diff", "timing_anomaly", "proxy_fingerprint"}

_CONF_RANK = {"low": 0, "medium": 1, "high": 2}


def _reflected(sig: Dict) -> bool:
    return bool((sig.get("details") or {}).get("reflected"))


def decide_verdict(signals: List[Dict], variant_count: int = 1) -> Dict:
    """Deterministic SSRF adjudication. Pure function of the signal set.

    Detection-first: nothing is dropped upstream; every finding gets a verdict so a
    generic/reflected hit stays visible but never masquerades as high-confidence.

    Returns {verdict, confidence, reasons}. verdict in {confirmed, probable, generic}.
    """
    names = [s.get("name") for s in signals]
    reasons: List[str] = []

    has_oob = "oob_callback" in names
    has_conn = "connection_error_ssrf_hint" in names
    real_content = sorted({s.get("name") for s in signals
                           if s.get("name") in CONTENT_PROOF and not _reflected(s)})
    reflected_content = sorted({s.get("name") for s in signals
                                if s.get("name") in CONTENT_PROOF and _reflected(s)})
    corroborating = sorted({n for n in names if n in CORROBORATING})

    if reflected_content:
        reasons.append(f"reflected_input_discounted:{reflected_content}")

    if has_oob:
        return {"verdict": "confirmed", "confidence": "high", "reasons": ["oob_callback"] + reasons}

    proof = ([ "connection_error_ssrf_hint"] if has_conn else []) + real_content
    if proof:
        reasons.append(f"proof_of_fetch:{sorted(set(proof))}")
        if variant_count >= 2 or corroborating:
            if variant_count >= 2:
                reasons.append(f"reproduced_variants:{variant_count}")
            if corroborating:
                reasons.append(f"corroborating:{corroborating}")
            return {"verdict": "probable", "confidence": "high", "reasons": reasons}
        reasons.append("single_variant_no_corroboration")
        return {"verdict": "probable", "confidence": "medium", "reasons": reasons}

    # No proof of fetch -> generic (visible, but not promoted).
    if corroborating:
        reasons.append(f"only_corroborating:{corroborating}")
    elif reflected_content:
        reasons.append("only_reflected_signals")
    else:
        reasons.append("no_discriminating_signal")
    return {"verdict": "generic", "confidence": "low", "reasons": reasons}


def demo() -> None:
    # Real: stockApi-style — server fetched (500 conn error) + reproduced + diff -> probable/high.
    tp = decide_verdict(
        [{"name": "connection_error_ssrf_hint"}, {"name": "baseline_differential"},
         {"name": "structured_diff"}],
        variant_count=76,
    )
    assert tp["verdict"] == "probable" and tp["confidence"] == "high", tp

    # FP: header echo — internal IP is just the injected payload reflected -> generic/low.
    fp = decide_verdict(
        [{"name": "internal_ip_leakage", "details": {"match": "10.0.0.1", "reflected": True}},
         {"name": "baseline_differential"}],
        variant_count=7,
    )
    assert fp["verdict"] == "generic" and fp["confidence"] == "low", fp

    # OOB beats everything.
    assert decide_verdict([{"name": "oob_callback"}])["verdict"] == "confirmed"

    # Genuine internal leak (not reflected) + corroboration -> probable/high.
    real_leak = decide_verdict(
        [{"name": "internal_ip_leakage", "details": {"match": "192.168.0.5", "reflected": False}},
         {"name": "baseline_differential"}],
        variant_count=1,
    )
    assert real_leak["verdict"] == "probable", real_leak
    print("ssrf_verdict demo OK")


if __name__ == "__main__":
    demo()

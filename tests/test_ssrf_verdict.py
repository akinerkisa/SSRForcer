from modules.ssrf_verdict import decide_verdict


def test_reflected_internal_ip_is_generic():
    v = decide_verdict(
        [{"name": "internal_ip_leakage", "details": {"match": "10.0.0.1", "reflected": True}},
         {"name": "baseline_differential"}],
        variant_count=7,
    )
    assert v["verdict"] == "generic"
    assert v["confidence"] == "low"


def test_connection_error_reproduced_is_probable_high():
    v = decide_verdict(
        [{"name": "connection_error_ssrf_hint"}, {"name": "baseline_differential"},
         {"name": "structured_diff"}],
        variant_count=76,
    )
    assert v["verdict"] == "probable"
    assert v["confidence"] == "high"


def test_oob_is_confirmed():
    assert decide_verdict([{"name": "oob_callback"}])["verdict"] == "confirmed"


def test_genuine_internal_leak_not_reflected():
    v = decide_verdict(
        [{"name": "internal_ip_leakage", "details": {"match": "192.168.0.5", "reflected": False}}],
        variant_count=1,
    )
    assert v["verdict"] == "probable"


def test_only_corroborating_is_generic():
    v = decide_verdict([{"name": "baseline_differential"}, {"name": "timing_anomaly"}], variant_count=3)
    assert v["verdict"] == "generic"


def test_e2e_partial_reflection_vs_real_fetch():
    """analyzer -> correlator: partial-reflection FP downgrades, real fetch stays high."""
    from modules.response_analyzer import ResponseAnalyzer
    from modules.result_correlator import ResultCorrelator
    an = ResponseAnalyzer()

    def mk(param, payload, url, status, content, i):
        r = {"url": url, "status_code": status, "content": content,
             "payload_info": {"payload_id": f"{param}-{i}", "param_name": param, "base_url": url,
                              "payload": payload, "injection_point": "param",
                              "request_id": f"r{param}{i}", "attempt_id": f"a{param}{i}"}}
        return an.analyze_response(r, oob_monitor=None, baseline_response=None)

    fp = [mk("X-Original-URL", "http://10.0.0.1:80", "http://t/x", 200,
             f"Error resolving host 10.0.0.1 on port 80 (attempt {i})", i) for i in range(7)]
    tp = [mk("stockApi", p, "http://t/product/stock", 500,
             "Internal Server Error: could not connect to localhost", i)
          for i, p in enumerate(("http://localhost/", "http://127.0.0.1/", "http://localhost:8080/admin"))]

    c = ResultCorrelator()
    c.correlate_response_patterns(fp + tp)
    byp = {f["parameter"]: f for f in c.ssrf_findings}

    assert byp["X-Original-URL"]["verdict"] == "generic"
    assert byp["X-Original-URL"]["confidence"] == "low"
    assert byp["X-Original-URL"]["type"] == "generic_candidate"
    assert byp["stockApi"]["verdict"] == "probable"
    assert byp["stockApi"]["confidence"] == "high"
    assert byp["stockApi"]["type"] == "potential_ssrf"

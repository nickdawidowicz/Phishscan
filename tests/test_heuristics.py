from phishscan.heuristics import analyze_url, score, verdict_from_score


def v(url):
    return verdict_from_score(score(analyze_url(url)))


def codes(url):
    return {f.code for f in analyze_url(url)}


def test_clean_site():
    assert v("https://github.com/anthropics") == "SAFE"


def test_typosquat():
    assert "typosquat" in codes("https://paypa1.com/login")


def test_brand_in_subdomain():
    assert "brand_in_host" in codes("https://paypal.com.secure-verify.xyz/signin")
    assert v("https://paypal.com.secure-verify.xyz/signin") == "PHISHING"


def test_userinfo_trick():
    assert "userinfo" in codes("http://google.com@evil.example/")


def test_ip_host():
    assert "ip_host" in codes("http://192.168.1.5/login")


def test_punycode():
    assert "punycode" in codes("https://xn--pypal-4ve.com")


def test_shortener():
    assert "shortener" in codes("https://bit.ly/abc")


def test_no_scheme_ok():
    assert v("example.com") == "SAFE"


def test_official_brand_domain_not_flagged():
    assert "brand_in_host" not in codes("https://www.paypal.com/signin")

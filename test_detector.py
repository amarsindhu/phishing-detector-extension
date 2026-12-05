from detector import analyze_url

SAMPLE_CASES = [
    ("https://www.telenor.com.pk", True),
    ("https://easypaisa.com.pk", True),
    ("https://www.google.com", True),
    ("https://github.com", True),
    ("http://telen0r-bonus.xyz/claim", False),
    ("http://192.168.1.45/login/verify", False),
    ("https://bit.ly/3xFakeOffer", False),
    ("http://easypaisa-reward-verify.top/otp", False),
]


def test_official_telenor_is_safe():
    assert analyze_url("https://www.telenor.com.pk").verdict == "Looks OK"


def test_fake_telenor_is_phishing():
    res = analyze_url("http://telen0r-bonus.xyz/claim", has_password_field=True)
    assert res.verdict == "Likely phishing"


def test_raw_ip_flagged():
    assert analyze_url("http://45.33.12.9/signin").verdict in {"Suspicious", "Likely phishing"}


def test_shortener_flagged():
    assert analyze_url("https://bit.ly/free-prize").verdict in {"Suspicious", "Likely phishing"}

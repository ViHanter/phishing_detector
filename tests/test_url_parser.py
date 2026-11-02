from parsers.url_parser import UrlFeatures, parse_url


def test_simple_url():
    f = parse_url("https://example.com/login")
    assert f.errors == []
    assert f.scheme == "https"
    assert f.hostname == "example.com"
    assert f.domain == "example"
    assert f.suffix == "com"
    assert f.subdomain_labels == []
    assert f.path == "/login"
    assert f.path_segments == ["login"]
    assert f.port is None
    assert f.query == ""


def test_brand_in_subdomain():
    f = parse_url("https://secure.sber.pay-login.com/login?a=1")
    assert f.errors == []
    assert f.domain == "pay-login"
    assert f.suffix == "com"
    assert f.subdomain_labels == ["secure", "sber"]
    assert f.path_segments == ["login"]
    assert f.query_params == {"a": "1"}


def test_ip_host():
    f = parse_url("http://192.0.2.1/x")
    assert f.hostname == "192.0.2.1"
    assert f.domain == "192.0.2.1"
    assert f.suffix == ""
    assert f.errors == []


def test_idn_punycode():
    f = parse_url("https://xn--80ak6aa92e.com/login")
    assert f.domain == "xn--80ak6aa92e"
    assert f.suffix == "com"


def test_credentials_in_netloc():
    f = parse_url("https://user:pass@example.com/login")
    assert f.errors == []
    assert f.netloc == "user:pass@example.com"
    assert f.hostname == "example.com"


def test_blank_query_value():
    f = parse_url("https://example.com/?a=&b=1")
    assert f.query_params == {"a": "", "b": "1"}


def test_empty_url():
    f = parse_url("   ")
    assert f.errors


def test_bad_port_no_exception():
    f = parse_url("http://example.com:70000")
    assert f.port is None
    assert f.errors


def test_broken_ipv6_no_exception():
    f = parse_url("http://[::1/login")
    assert f.errors
    assert isinstance(f, UrlFeatures)


def test_is_ip_host():
    f = parse_url("http://192.0.2.1/x")
    assert f.is_ip_host is True

    f = parse_url("https://example.com/")
    assert f.is_ip_host is False


def test_is_idn():
    f = parse_url("https://xn--80ak6aa92e.com/login")
    assert f.is_idn is True
    assert f.idn_labels == ["xn--80ak6aa92e"]

    f = parse_url("https://example.com/")
    assert f.is_idn is False
    assert f.idn_labels == []


def test_shortener():
    f = parse_url("https://bit.ly/abc")
    assert f.shortener == "bit.ly"

    f = parse_url("https://example.com/")
    assert f.shortener == ""

    # у IP domain непустой (весь IP), но шортенером быть не может
    f = parse_url("http://192.0.2.1/x")
    assert f.shortener == ""


def test_has_credentials():
    f = parse_url("https://user:pass@example.com/")
    assert f.has_credentials is True

    f = parse_url("https://example.com/")
    assert f.has_credentials is False


def test_non_standard_port():
    f = parse_url("https://example.com:8443/login")
    assert f.non_standard_port is True

    # порт не указан вовсе — это не "нестандартный порт"
    f = parse_url("https://example.com/login")
    assert f.non_standard_port is False

    # стандартные порты — тоже не признак (стража бага с `or` vs `and`)
    f = parse_url("https://example.com:443/login")
    assert f.non_standard_port is False


def test_numeric_features():
    f = parse_url("https://secure.sber.pay-login.com/a/b?a=1")
    assert f.subdomain_count == 2
    assert f.path_depth == 2
    assert f.url_length > 0


def test_numeric_features_on_untouched_url():
    # ранний return по ошибке: разбор до слоя 2 не дошёл,
    # числовые остаются дефолтными нулями — это контракт, а не баг
    f = parse_url("   ")
    assert f.subdomain_count == 0
    assert f.path_depth == 0
    assert f.url_length == 0

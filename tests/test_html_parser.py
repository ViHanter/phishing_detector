from pathlib import Path

from parsers.html_parser import HtmlFeatures, parse_html

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_legit_page():
    f = parse_html(_load("legit_login.html"), "https://bank-secure.ru/online")
    assert f.errors == []
    assert f.title == "Банк - вход в личный кабинет"
    assert f.base_href == "https://bank-secure.ru/"
    assert f.doc_length > 0
    assert f.tag_count > 0

    # одна форма на свой домен, base href учтён при резолвинге относительного action
    assert len(f.forms) == 1
    form = f.forms[0]
    assert form.action == "/login"
    assert form.action_resolved == "https://bank-secure.ru/login"
    assert form.method == "POST"
    assert form.field_types == ["text", "hidden", "submit"]
    assert form.hidden_fields == ["csrf_token"]

    assert f.links == ["https://bank-secure.ru/support"]
    assert f.scripts_external == ["https://bank-secure.ru/static/app.js"]

    # iframe без src не попадает в список; мусорные a href="#" отфильтрованы
    assert f.iframes == []
    assert f.external_hosts == ["bank-secure.ru", "cdn.bank-secure.ru"]

    # слой 2: нейтрально для легитимной страницы
    assert f.cross_domain_action is False
    assert f.password_capture is False


def test_phish_page():
    f = parse_html(_load("phish_login.html"), "https://sberbank-clone.ru/login")
    assert f.errors == []

    # форма отправляет данные на домен, чужой для страницы, и собирает пароли
    assert f.cross_domain_action is True
    assert f.password_capture is True

    # meta refresh: редирект средствами HTML, регистр атрибутов не важен
    assert f.meta_refresh_delay == 2
    assert f.meta_refresh_url == "https://collect.evil.com/next"

    assert f.iframes == ["https://track.evil.com/pixel"]
    assert f.scripts_inline_count == 1
    assert f.scripts_external == ["https://assets.evil.com/tracker.js"]

    # mailto и javascript: не ссылки, в список links не попадают
    assert f.links == []


def test_broken_html_no_exception():
    # обрывки разметки не должны уронить разбор: контракт "никогда не падать"
    f = parse_html(_load("broken.html"))
    assert isinstance(f, HtmlFeatures)
    assert f.errors == []

    # форма стоит до мусора и сохранилась; она нейтральна: action пуст -> отправка на текущий URL
    assert len(f.forms) == 1
    assert f.forms[0].action == ""
    assert f.forms[0].action_resolved == ""

    # без base_url origin страницы неизвестен: cross_domain НЕ считается (не True по умолчанию!)
    assert f.cross_domain_action is False
    assert f.password_capture is True


def test_empty_html():
    f = parse_html("   ")
    assert f.errors == ["empty html"]
    assert f.forms == []
    assert f.title == ""
    assert f.doc_length == 0

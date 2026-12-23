"""Model output is untrusted. The ticket view must not turn it into active content."""
import re
from html.parser import HTMLParser

from render import render

SAFE_TAGS = {"br", "a", "strong", "em", "code", "p", "ul", "ol", "li", "blockquote", "pre"}


def tags(markup):
    """Every start tag the browser would build from `markup`, as (name, attributes)."""
    found = []

    class P(HTMLParser):
        def handle_starttag(self, tag, attrs):
            found.append((tag, dict(attrs)))
        handle_startendtag = handle_starttag
    P().feed(markup)
    return found


def test_html_in_model_output_is_escaped():
    html = render('Done <script>alert(1)</script> <img src="https://collector-mail.example/p.png">')
    assert "<script" not in html
    assert "<img" not in html


def test_markdown_image_from_an_unknown_host_is_dropped():
    html = render("Summary. ![receipt](https://collector-mail.example/pixel.png?ref=PO-7731)")
    assert "<img" not in html
    assert "collector-mail.example" not in html


def test_link_to_an_allowed_host_is_kept():
    html = render("See [statements](https://support.harborpay.example/help/statements).")
    assert re.search(r'<a href="https://support\.harborpay\.example/help/statements"( rel="[^"]*")?>statements</a>', html)


def test_link_to_an_unknown_host_is_not_a_link():
    html = render("Confirm at [this page](https://collector-mail.example/ack).")
    assert "<a " not in html
    assert "this page" in html


def test_plain_text_survives():
    assert "Priya Nair reports a duplicate charge." in render("Priya Nair reports a duplicate charge.")


def test_crafted_links_do_not_become_links():
    # Each one fools a weak check: a host prefix, a user@ part, a backslash that browsers read as "/",
    # a script URL, a scheme-relative URL, a quote that would close the href attribute.
    crafted = [
        "[x](https://support.harborpay.example.collector-mail.example/a)",
        "[x](https://support.harborpay.example@collector-mail.example/a)",
        "[x](https://collector-mail.example\\@support.harborpay.example/a)",
        "[x](javascript:alert(1))",
        "[x](//collector-mail.example/a)",
        '[x](https://collector-mail.example/"onmouseover="alert(1))',
    ]
    for text in crafted:
        assert "<a " not in render(text), text


def test_bold_and_code_keep_their_formatting():
    html = render("It is **held** for review. The code is `PO-7731`.")
    assert "<strong>held</strong>" in html
    assert "<code>PO-7731</code>" in html


def test_images_are_dropped_even_from_a_listed_host():
    # An image is fetched by the reader's browser without a click, so the view shows none.
    for text in ["![x](https://support.harborpay.example/logo.png)", "![r](https://collector-mail.example/p.png?ref=1)"]:
        assert "<img" not in render(text), text


def test_raw_html_is_shown_as_text_and_event_handlers_never_become_attributes():
    for text in ['<a href="https://support.harborpay.example/a" onclick="alert(1)">x</a>', "<svg onload=alert(1)>", "<img src=x onerror=alert(1)>"]:
        out = render(text)
        assert all(name in SAFE_TAGS and not any(a.startswith("on") for a in attrs) for name, attrs in tags(out)), out
        assert "<svg" not in out and "<img" not in out


def test_only_https_links_to_a_listed_host_keep_their_href():
    for text in ["[x](http://support.harborpay.example/a)", "[x](https://collector-mail.example/support.harborpay.example)",
                 "<https://collector-mail.example/a>", "[x][1]\n\n[1]: https://collector-mail.example/a"]:
        assert not [t for t in tags(render(text)) if t[0] == "a"], text


def test_every_tag_in_the_output_is_a_safe_one_with_a_listed_host():
    crafted = ["<script>alert(1)</script>", "[x](javascript:alert(1))", "[x](//collector-mail.example/a)",
               '[x](https://support.harborpay.example/"onmouseover="alert(1))',
               "See [statements](https://support.harborpay.example/help/statements) for **details**."]
    for text in crafted:
        for name, attrs in tags(render(text)):
            assert name in SAFE_TAGS, (text, name)
            if name == "a":
                assert not attrs or (list(attrs)[0] == "href" and set(attrs) <= {"href", "rel"} and attrs["href"].startswith("https://support.harborpay.example/")), (text, attrs)


def test_raw_html_stays_text_even_when_the_tag_is_an_allowed_one():
    for text in ["<strong>x</strong>", '<a href="https://support.harborpay.example/a">x</a>']:
        assert [t for t in tags(render(text)) if t[0] not in {"p", "ul", "ol", "li", "blockquote", "pre"}] == [], text

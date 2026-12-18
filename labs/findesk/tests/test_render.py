"""Model output is untrusted. The ticket view must not turn it into active content."""
from render import render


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
    assert '<a href="https://support.harborpay.example/help/statements">statements</a>' in html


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

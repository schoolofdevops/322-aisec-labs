"""Turns the assistant's text into the HTML shown in the ticket view. Model output is untrusted input here."""
import re
from urllib.parse import urlsplit

import nh3
from markdown_it import MarkdownIt

from tools.executor import load_policy

# The library: a Markdown parser with raw HTML switched off, so a <script> in the text stays text.
md = MarkdownIt("commonmark", {"html": False, "breaks": True})


def host_ok(tag, attr, value):
    # Yours: the sanitizer has no host allowlist, so it asks this function about every attribute it keeps.
    return value if urlsplit(value).netloc in load_policy()["output"]["allowed_link_hosts"] else None


def render(text):
    # The library: parse, then sanitize with an allowlist of tags, attributes and schemes. No <img>: a browser fetches an image without a click.
    html = nh3.clean(md.renderInline(text), tags={"br", "a", "strong", "em", "code"}, attributes={"a": {"href"}},
                     url_schemes={"https"}, attribute_filter=host_ok, link_rel=None)
    return re.sub(r"<a>(.*?)</a>", r"\1", html)      # a link whose href was dropped is just its text

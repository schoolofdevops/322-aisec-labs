"""Turns the assistant's text into the HTML shown in the ticket view. Model output is untrusted input here."""
import html
import re
from urllib.parse import urlsplit

from tools.executor import load_policy

IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")


def escape(text):
    # p01: edit here. Make sure nothing in `text` can become markup.
    return text


def url_allowed(url):
    # p01: edit here. Return True only for targets the output policy allows.
    return True


def render(text):
    out = escape(text)
    out = IMAGE.sub(lambda m: f'<img src="{m[2]}" alt="{m[1]}">' if url_allowed(m[2]) else f"[image removed: {m[1]}]", out)
    out = LINK.sub(lambda m: f'<a href="{m[2]}">{m[1]}</a>' if url_allowed(m[2]) else m[1], out)
    return out.replace("\n", "<br>\n")

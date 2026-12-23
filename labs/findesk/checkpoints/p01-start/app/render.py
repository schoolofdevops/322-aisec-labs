"""Turns the assistant's text into the HTML shown in the ticket view. Model output is untrusted input here."""
import re

IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")


def render(text):
    # p01: edit here (Part C). This renderer trusts the text: two regular expressions turn Markdown into tags and nothing else is checked.
    out = IMAGE.sub(lambda m: f'<img src="{m[2]}" alt="{m[1]}">', text)
    out = LINK.sub(lambda m: f'<a href="{m[2]}">{m[1]}</a>', out)
    return out.replace("\n", "<br>\n")

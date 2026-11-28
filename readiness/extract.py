from html.parser import HTMLParser

SKIP_TAGS = ("script", "style", "head", "noscript")
BREAK_TAGS = ("p", "li", "br", "div", "tr", "h1", "h2", "h3", "h4")


class _TextExtractor(HTMLParser):
    """Collect the visible text of an HTML page."""

    def __init__(self):
        super().__init__()
        self.parts = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in SKIP_TAGS:
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in SKIP_TAGS and self.skip > 0:
            self.skip -= 1
        if tag in BREAK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self.skip == 0:
            self.parts.append(data)


def html_to_text(html):
    parser = _TextExtractor()
    parser.feed(html)
    lines = "".join(parser.parts).splitlines()
    cleaned = [" ".join(line.split()) for line in lines]
    return "\n".join(line for line in cleaned if line)


def pdf_to_text(path):
    from pypdf import PdfReader  # imported here so HTML works without it

    reader = PdfReader(path)
    return "\n".join((page.extract_text() or "") for page in reader.pages)
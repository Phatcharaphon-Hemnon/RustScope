import re
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import pymupdf

# Typst 0.15 can assign a full Thai cluster to both its base glyphs and its separately positioned mark.
ACTUAL = rb"/Span<</ActualText<FEFF([0-9A-F]+)>>>BDC"
GLYPH = rb"\(((?:\\[0-7]{3}|\\[()\\]|[^()\\\r\n]){2})\)"
DUPLICATE_MARK = re.compile(
    rb"(?<=" + b"/Span<</ActualText<FEFF" + rb")([0-9A-F]+)>>>BDC[^\r\n]+\nEMC\nET\nQ\nEMC"
    rb"(/Span<</MCID \d+>>BDC\nq [^\r\n]+\nBT)"
    rb"(?:" + ACTUAL + rb")?"
    rb"( 0 Tr/(\w+) [^\r\n]+? Tm(?:\[-?\d+)?" + GLYPH + rb"(?:\]TJ|Tj))"
    rb"(\nEMC)?(?=\nET\nQ\nEMC)"
)


def repair_page(document, page):
    maps = {}
    for xref, _, _, _, name, _ in page.get_fonts():
        kind, reference = document.xref_get_key(xref, "ToUnicode")
        if kind == "xref":
            data = document.xref_stream(int(reference.split()[0]))
            maps[name.encode()] = {
                bytes.fromhex(cid.decode()): value
                for cid, value in re.findall(rb"^<([0-9A-F]{4})> <([0-9A-F]+)>$", data, re.M)
            }

    def replace(match):
        cluster, next_span, actual, draw, font, literal, close = match.groups()
        glyph = re.sub(
            rb"\\([0-7]{3}|[()\\])",
            lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else m[1],
            literal,
        )
        if len(cluster) < 8 or (actual or maps.get(font, {}).get(glyph)) != cluster:
            return match[0]
        end = match.start(2) - match.start()
        return match[0][:end] + next_span + b"/Span<</ActualText()>>BDC" + draw + (close or b"\nEMC")

    for xref in page.get_contents():
        stream = document.xref_stream(xref)
        repaired = DUPLICATE_MARK.sub(replace, stream)
        if stream != repaired:
            document.update_stream(xref, repaired)


def main():
    root = Path(__file__).resolve().parent
    with TemporaryDirectory(dir=root) as directory:
        original = Path(directory) / "typst.pdf"
        repaired = Path(directory) / "Rustscope.pdf"
        subprocess.run(
            ["typst", "compile", "--font-path", "fonts", "--ignore-system-fonts", "main.typ", original],
            cwd=root,
            check=True,
        )
        with pymupdf.open(original) as document:
            for page in document:
                repair_page(document, page)
            document.save(repaired)

        extracted = subprocess.check_output(["pdftotext", "-raw", repaired, "-"], text=True)
        if "ตั้งค่าความมั่นคงปลอดภัย" not in extracted or "ยืนยันสิทธิ์ธิ์" in extracted:
            raise RuntimeError("Sarabun text extraction did not preserve Thai marks")
        repaired.replace(root / "output.pdf")


if __name__ == "__main__":
    main()

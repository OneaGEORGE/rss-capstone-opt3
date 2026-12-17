#!/usr/bin/env python3
"""Minimal Markdown -> .docx for report/REPORT.md (pandoc is missing on this VM: evidence/env/versions.txt).
Handles headings, paragraphs, **bold**/*italic*/`code`, lists, pipe tables, fenced and 4-space code blocks,
images (several on one line = side by side) and <!-- PAGEBREAK -->. Uses python-docx (already installed).
Run: python3 tools/md2docx.py report/REPORT.md report/report.docx"""
import os
import re
import sys

from docx import Document
from docx.enum.section import WD_ORIENT  # noqa: F401
from docx.enum.text import WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

FONT, MONO = 'Liberation Sans', 'Liberation Mono'
IMG = re.compile(r'!\[([^\]]*)\]\(([^)]+)\)')


def inline(par, text, size=None, mono=False):
    for tok in re.split(r'(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)', text):
        if not tok:
            continue
        if tok.startswith('**'):
            r = par.add_run(tok[2:-2]); r.bold = True
        elif tok.startswith('`'):
            r = par.add_run(tok[1:-1]); r.font.name = MONO
        elif tok.startswith('*') and len(tok) > 2:
            r = par.add_run(tok[1:-1]); r.italic = True
        else:
            r = par.add_run(tok)
        if mono:
            r.font.name = MONO
        if size:
            r.font.size = Pt(size)


def tight(par, after=2):
    pf = par.paragraph_format
    pf.space_before, pf.space_after, pf.line_spacing = Pt(0), Pt(after), 1.0


def code(doc, lines):
    for ln in lines:
        p = doc.add_paragraph()
        tight(p, 0)
        r = p.add_run(ln if ln else ' ')
        r.font.name, r.font.size = MONO, Pt(6.5)
    tight(p, 4)


def borders(table):
    tbl = table._tbl
    pr = tbl.tblPr
    b = OxmlElement('w:tblBorders')
    for e in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'):
        el = OxmlElement(f'w:{e}')
        el.set(qn('w:val'), 'single'); el.set(qn('w:sz'), '4'); el.set(qn('w:color'), '999999')
        b.append(el)
    pr.append(b)


def md_table(doc, rows):
    cells = [[c.strip().replace('\\|', '|') for c in re.split(r'(?<!\\)\|', r.strip().strip('|'))] for r in rows]
    cells = [c for c in cells if not all(re.fullmatch(r':?-+:?', x) for x in c)]
    ncol = len(cells[0])
    size = 7 if ncol <= 5 and max(len(' '.join(c)) for c in cells) > 180 else (7.5 if ncol > 5 else 8)
    t = doc.add_table(rows=len(cells), cols=ncol)
    t.autofit = False
    borders(t)
    # column widths proportional to content length (capped), page text width 17.4 cm
    want = [min(max(len(r[j]) if j < len(r) else 0 for r in cells), 70) + 4 for j in range(ncol)]
    widths = [Cm(17.4 * w / sum(want)) for w in want]
    for j, col in enumerate(t.columns):
        col.width = widths[j]
    for row in t.rows:
        for j, c in enumerate(row.cells):
            c.width = widths[j]
    for i, row in enumerate(cells):
        for j in range(ncol):
            p = t.cell(i, j).paragraphs[0]
            tight(p, 0)
            inline(p, row[j] if j < len(row) else '', size)
            if i == 0:
                for r in p.runs:
                    r.bold = True
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def images(doc, line, base):
    imgs = IMG.findall(line)
    w = Cm(16.5 / len(imgs)) if len(imgs) > 1 else Cm(10.5)
    if len(imgs) == 1:
        doc.add_picture(os.path.join(base, imgs[0][1]), width=w)
        p = doc.add_paragraph(); tight(p, 6); inline(p, imgs[0][0], 8)
        p.runs[0].italic = True
        return
    t = doc.add_table(rows=2, cols=len(imgs))
    for j, (cap, path) in enumerate(imgs):
        t.cell(0, j).paragraphs[0].add_run().add_picture(os.path.join(base, path), width=w - Cm(0.3))
        inline(t.cell(1, j).paragraphs[0], cap, 8)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def main(src, dst):
    base = os.path.dirname(os.path.abspath(src))
    lines = open(src, encoding='utf-8').read().splitlines()
    doc = Document()
    doc.core_properties.author = 'George Onea'
    doc.core_properties.title = 'RSS Capstone Option 3: authenticated IoT telemetry'
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.left_margin = sec.right_margin = Cm(1.8)
    sec.top_margin = sec.bottom_margin = Cm(1.6)
    st = doc.styles['Normal']
    st.font.name, st.font.size = FONT, Pt(9.5)
    st.element.rPr.rFonts.set(qn('w:eastAsia'), FONT)
    for name, sz in (('Title', 17), ('Heading 1', 13), ('Heading 2', 11), ('Heading 3', 10)):
        doc.styles[name].font.name, doc.styles[name].font.size = FONT, Pt(sz)
    i, para, in_comment = 0, [], False

    def flush():
        if para:
            p = doc.add_paragraph(); tight(p, 4); inline(p, ' '.join(para)); para.clear()
    while i < len(lines):
        ln = lines[i]
        s = ln.strip()
        if s == '<!-- PAGEBREAK -->':
            flush(); doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE); i += 1; continue
        if s.startswith('<!--'):
            flush(); i += 1; continue
        if s.startswith('```'):
            flush(); j = i + 1
            while j < len(lines) and not lines[j].strip().startswith('```'):
                j += 1
            code(doc, lines[i + 1:j]); i = j + 1; continue
        if ln.startswith('    ') and not para:
            j = i
            while j < len(lines) and (lines[j].startswith('    ') or not lines[j].strip()) and \
                    not (not lines[j].strip() and (j + 1 >= len(lines) or not lines[j + 1].startswith('    '))):
                j += 1
            code(doc, [x[4:] for x in lines[i:j]]); i = j; continue
        if s.startswith('|'):
            flush(); j = i
            while j < len(lines) and lines[j].strip().startswith('|'):
                j += 1
            md_table(doc, lines[i:j]); i = j; continue
        m = re.match(r'(#+) (.*)', s)
        if m:
            flush(); lvl = len(m.group(1)) - 1
            h = doc.add_heading(level=lvl); inline(h, m.group(2)); i += 1; continue
        if IMG.search(s):
            flush(); images(doc, s, base); i += 1; continue
        m = re.match(r'(- |\d+\. )(.*)', s)
        if m:
            flush()
            p = doc.add_paragraph(style='List Bullet' if m.group(1) == '- ' else 'List Number')
            tight(p, 2); inline(p, m.group(2)); i += 1; continue
        if not s:
            flush(); i += 1; continue
        para.append(s); i += 1
    flush()
    doc.save(dst)
    print('wrote', dst)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])

#!/bin/bash
# report/REPORT.md -> report/report.docx -> RSS_Capstone_Opt3_Onea_Nita_Report.pdf (pandoc missing: python-docx + soffice)
cd "$(dirname "$0")/.." || exit 1
PREFIX=RSS_Capstone_Opt3_Onea_Nita
python3 tools/md2docx.py report/REPORT.md report/report.docx || exit 1
(cd report && timeout 180 soffice --headless --convert-to pdf report.docx >/dev/null 2>&1) || exit 1
mv report/report.pdf "$PREFIX"_Report.pdf
pdfinfo "$PREFIX"_Report.pdf | grep Pages
pdftotext "$PREFIX"_Report.pdf - | awk '/\f/{p++} /Appendix A\. Diffs against/{print "main body pages (before Appendix):", p; exit}'

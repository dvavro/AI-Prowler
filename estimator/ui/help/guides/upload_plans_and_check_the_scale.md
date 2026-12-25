# Upload plans and check the scale
<!-- screen: plans; words: upload, plans, pdf, sheets, scale, calibrate, viewport, read, blueprint, scan, photo, dwg, dxf, needs review -->
The plan engine reads a PDF plan set (or a DWG / DXF drawing): it splits it into sheets, reads each title block (sheet number, title, revision) and finds each view's scale. Check the scales before anything is measured. Plans must be PDF, DWG or DXF — photos of plans can't be used.

1. Open the project and, under **Plans**, choose the PDF (a scanned PDF is fine), DWG or DXF and click **📖 Upload and read**. That one click checks the file, adds it to the project and starts reading it. You can choose many files at once, or drop them on the box: a list shows each one waiting, uploading, being read or done, and a problem with one doesn't stop the others. Plans are read one at a time by AI-Prowler itself and use no AI credits. It only stops to ask if the check finds a problem (for example a DWG with no converter on this PC).
2. Click the file name to open the plan set. The page updates by itself while it reads. (To read a set again later, click **Read the plans again…** and **Yes**.)
3. Look down the sheet list. Each sheet shows its number, title, discipline and the scales found. A yellow **needs a scale** means a view has no scale yet.
4. Click a sheet. The views are outlined on the drawing: blue has a scale, dashed yellow has none, dotted grey is not to scale (NTS).
5. To fix a scale, type it as written on the drawing (for example 1/4" = 1'-0") next to the view and click **Set…**, then **Yes**.
6. No scale written? Click **📏 Calibrate…**, click both ends of something you know the length of (a dimension line or a door), type the real length (for example 12'-6") and click **Set the scale…**, then **Yes**.

## Good to know
- Changing a scale re-measures everything in that view.
- Scanned PDFs: a tilted scan is straightened and a blueprint (light lines on a dark sheet) is turned the right way round. Walls and straight lines are traced, and with OCR (Tesseract) installed the words are read too. Everything found on a scan says **needs review**: check each quantity on the plan before approving it.
- Photos of plans can't be uploaded: use the PDF or the CAD drawing (DWG / DXF). For a quick service job (pressure washing and the like) a photo can still be used in **Quick estimate**.
- Only have a paper set? Scan it to PDF (a copier or scanning app does this) rather than taking photos, and ask the designer for the PDF or CAD file when you can.
- **Found on this sheet** lists the walls and rooms the engine found (and, for DXF drawings, symbols, notes and dimensions), with their measured totals once the view has a scale.
- DXF drawings are read at real size, so they never need a scale. DWG files are converted to DXF when the free **ODA File Converter** (opendesign.com, Guest Files) or LibreDWG is installed on this PC; the Estimator tab's **CAD and tools** section shows whether one was found. Without one, save the drawing as DXF from your CAD program, or print to PDF.
- Revised plans: pick **New revision of #… (removes the old one)** in **This is** when you upload. The old plans and their measurements are removed, and you measure the new ones from scratch — see "Replace plans with a new revision".
- For Electrical, upload the floor plan as a DXF so **⚡ Run wiring** can route the cable — see "Run the wiring".
- Owners and estimators can read plans and set scales; reviewers and field staff can look at them.

**Sheet names.** Each sheet gets its name from its title block as TITLE_NUMBER, for example WATER PLAN 5 OF 6_114, also when the letters are only drawn as lines or run up the side. A name AI-Prowler isn't sure of is left blank for you. On **Plans & drawings**, **🏷 Name the sheets** reads the ones without a name again (no AI credits), shows what it read, and renames the ticked ones; for any it can't read you can ask the AI, which uses credits. To change one name, click it, type, and press Enter. When two sheets have the same number, AI-Prowler warns you there and on Plans & drawings until it's fixed.

**Scales.** **📏 Read the scales** on Plans & drawings finds the scale printed with each drawing on the sheets that need one (no AI credits), shows them, and sets the ticked ones. Profiles and cross sections often have two scales, such as HORIZONTAL/VERTICAL = 20'/2'. Both are used: a line drawn on a profile gives its true length, how far it runs, how far it falls and its slope. To set them by hand, type the horizontal scale and, beside it, the vertical one, or calibrate twice: once "across only" and once "up and down only".

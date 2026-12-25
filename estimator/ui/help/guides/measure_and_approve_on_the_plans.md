# Measure and approve on the plans
<!-- screen: takeoffs; words: distance, civil, pipe, inlet, manhole, takeoff, measure, measurement, approve, blueprint review, ai auto measure, auto measure, auto count, ai auto run, auto run, keep approved items on rerun, rerun, audit, clean up, area, length, count, room, wall, layers, review queue, lock, suggestion -->
Measure from plans (takeoff) is where you check what gets priced. Only approved measurements are priced, and an approved measurement is locked: the AI can only suggest a change to it, never overwrite it.

1. Open **Measure** and pick the project (or click **📏 Measure from plans (takeoff)** on the project page). Read the plans first if you haven't. The **🧭 Director** box at the top says what to do next.
2. Click **🤖 AI Auto Measure/Count**. It reads the sheets switched on for the trade and proposes the quantities (for Electrical it also runs the wiring — see "Run the wiring"). Hover over the button first: it says what that trade's run needs and what makes it read well. While it works, the waiting message shows what the AI is doing right now. With more than one trade, pick the trade beside the button.
3. Pick a sheet at the top. Scroll to zoom, drag to move around, or use **＋**, **－** and **Fit**. The drawing gets sharper as you zoom in.
4. The **Measurements** tab lists everything by trade and room with running totals. Click a measurement: its symbols light up on the drawing (a cable from the wiring run lights up its circuits) and a review card opens under it with **✓ Approve**, **✕ Reject**, **Detail** and **Close**. On a count, click a symbol on the drawing to take it off the count or add it. Tick **Review queue (lowest confidence first)** to check the doubtful ones first.
5. **Detail** shows how it was worked out, the sheet, the view and its scale, the drawing objects it came from, its confidence and who proposed and approved it. **Correct…** changes the number, label or room; **Reject…** needs a reason (it's kept in the history but never priced).
6. Click **🧹 Audit & clean up** to find what still needs a person — counts priced twice, items waiting, counts the drawing disagrees with — and fix them in one go.
7. To measure by hand, pick a tool: **📏 Length** (click along it, double-click to finish), **⬠ Area** (click the corners, click the first point to close), **▭ Rectangle** (two corners) or **✚ Count** (click each one, then **Finish**). Or select rooms or walls (Shift-click for more) and click **Make a measurement from these…**. A view with no scale can't be measured: use **📐 Calibrate** (click both ends of a known distance and type its real length).
8. Tick **Approve it now** when you save to approve in one step, or use **Approve all…** to approve every proposal at or above a confidence.

## Running it again
- **Keep approved items on rerun** (beside AI Auto Measure/Count, ticked by default): a rerun keeps what you already approved and only proposes the rest. When the rerun measures an approved item differently, the new value waits as a suggested change.
- Untick it to start the trade over from scratch: approved AI results on the sheet are replaced too (what you drew or typed is never touched).
- On an approved measurement, **Suggest a change…** records a different number beside the approved one. A person clicks **Accept the suggestion…** to use it. A rerun, re-reading the plans or changing a scale also shows up as a suggestion, or as "re-measure".

## Good to know
- **📏 Distance** shows the real distance between two points you click, sloped or not. Nothing is saved: use it to check a number. Esc stops it.
- **Civil** (storm, sewer, water): the run reads the pipe lengths and sizes written on every sheet and counts inlets, manholes, headwalls, plastic basins, wyes, bends and tie-ins, each one once. A ⚠ on a measurement says what didn't agree with the stations or the structure numbers. Valves, hydrants and fittings on water plans are only symbols: use **✳ Add symbol** or type them in.
- While drawing, points snap to the corners of what's on the plan (a red ring shows the snap); hold **Alt** to place a point freely, hold **Shift** to keep a line straight across or down, and press **Backspace** to take back the last point. A drawn area can be saved as its **perimeter** instead (for example baseboard round a room).
- **＋ Type a number in…** adds a measurement without drawing (from a site visit or a schedule).
- The **To measure** tab lists every quantity each trade needs and the tool for it. When the job has none of something (no drive gates, no inspections), click **0 — none on this job** on its row: it saves 0, so it's priced as nothing and stops asking.
- The **Lines** tab lists the estimate's priced lines: click one to highlight every measurement behind it.
- The **Layers** tab shows and hides groups (Rooms, Walls, Doors & windows, Electrical, Plumbing…) and locks them so they can't be clicked.
- Every AI Auto Measure/Count is listed on **Agents → 🤖 AI Auto Measure/Count runs**, with what it proposed, what it cost and why it failed if it did.
- Owners and estimators measure. Owners, estimators and reviewers approve, correct and reject. Office and field staff don't see Measure.

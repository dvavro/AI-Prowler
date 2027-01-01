# AI-Prowler — Complete User Guide
## Version 10.0.0 — updated December 30, 2026

---

## Table of Contents

1. What is AI-Prowler?
2. Installation
3. Connecting Claude Desktop via MCP
4. Indexing Your Documents
5. Agentic RAG — How Claude, Muse, or Grok Uses Your Knowledge Base
6. MCP Tools Reference
7. Remote Access — Claude.ai on Mobile and Web
8. Mobile Subscription Management
9. Business Server Mode — Multi-User Access (roles, scopes, Admin tab, Jobs App access)
10. Small Business Service Tools & Job Tracker Workflow (Job Board & SQLite-Backed Database)
11. SMS & WhatsApp Messaging
12. Quick Links Tab
13. Settings & Configuration
14. Supported File Types
15. OCR — Scanned Documents & Images
15a. Bilingual Language Support (English + Spanish)
16. Email Indexing
17. Scheduling & Automation
18. GPU Support
19. Debugging & Log Files
20. Troubleshooting
21. Uninstalling
22. Self-Learning System
23. Welcome Page & Update Notifications
24. Heartbeats & Analytics
25. Jobs PWA App (the mobile app for crews and owners — incl. roles & data access in server mode)
26. Remote PWA App
27. Service Desk (tickets)
28. AI Agents — Service Desk, Booking & scheduling, Jobs (with Route flow) and HR
29. Estimator — Estimates, Measuring and Bids (incl. public bid packages, license & permit and tax reviews)
30. CRM — Customers, Sales & Marketing (incl. Lead sources, the Request-a-bid page and Public bids)
31. Lexi — your AI-Prowler assistant (after the appendixes at the end of this guide)

---

## 1. What is AI-Prowler?

AI-Prowler is an Agentic RAG (Retrieval-Augmented Generation) knowledge base for Windows. It indexes your local documents into a private ChromaDB vector database and exposes them to Claude, Muse, or Grok as a suite of intelligent search and retrieval tools.

**The key difference from traditional RAG:**

Traditional RAG retrieves a chunk, hands it to a small local model, and gets a mediocre answer. AI-Prowler's Agentic RAG lets Claude, Muse, or Grok actively drive the research process:

- Claude, Muse, or Grok decides what to search for based on your question
- It evaluates what it finds and identifies gaps
- It reformulates queries and searches again
- It reads surrounding context when a result is incomplete
- It synthesizes a comprehensive answer from everything it gathered

This produces dramatically better results — equivalent to having a skilled research assistant who knows your entire document library. Hardware requirements are minimal. Because Claude, Muse, or Grok does the reasoning, AI-Prowler only needs to run the embedding model (~400 MB RAM) and ChromaDB. No GPU is required. No large local AI model is needed.

### Key Capabilities

Beyond core document search, AI-Prowler includes:

- **Lexi, your AI-Prowler assistant** — talk or type in every app and in the AI-Prowler window. She shows you how to do something, explains it, or does it for you once you approve. See **Lexi — your AI-Prowler assistant**.
- **Estimator** — takeoffs from construction plans, service jobs measured on a satellite map, quotes and bids. See **Section 29**.
- **CRM** — customers, leads, deals, follow-ups, marketing and public bids. See **Section 30**.
- **Service Desk and AI agents** — customer tickets, online booking, and agents that help with tickets, bookings, jobs and HR. See **Sections 27 and 28**.
- **Self-Learning knowledge base** — Claude, Muse, or Grok can record business lessons, fact corrections, project insights, and process improvements into a structured knowledge base, and checks that knowledge before answering future questions. Instant — no GPU training required. Managed through a dedicated 🧠 Learnings tab in the GUI. See **Section 22**.
- **Business Server Mode** — multi-user team deployments with roles, scopes, and role-based tool access, so a whole company reaches one shared knowledge base from Claude, Muse, or Grok on their own phones and laptops. See **Section 9**.
- **Small Business / Job Tracker tools** — a full contractor workflow (customers, scheduling, quoting, invoicing, route planning, time tracking, AR aging) that Claude, Muse, or Grok reads and writes in plain English, backed by a SQLite database (`ai_prowler_jobs.db`). Excel is available as a generated export. See **Section 10**.
- **Job Board** — a live admin kanban/grid of the day's jobs, updating on a 1-minute poll as crew clock in, upload photos, and complete work, with safe concurrent editing all day long. See **Section 10 → Job Board**.
- **Data Portability** — export to Excel/CSV/QuickBooks-ready CSV for accountants and bookkeeping, plus lossless backup/restore for safekeeping or moving to a new PC. See **Section 10 → Data Portability**.
- **Two-way SMS & WhatsApp messaging** — field crew can send and receive SMS and WhatsApp messages to customers directly from Claude, Muse, or Grok, with real-time inbound capture via webhook (no polling lag). Provider abstraction supports Twilio, SignalWire, Vonage, and WhatsApp Business API. See **Section 11**.
- **File editing & code tools** — Claude, Muse, or Grok can create, edit, and manage files directly (exact-match replace, line-number replace, directory tools, backups), plus run and debug scripts. On Personal installs, the **Coding Tools** add safe patch edits, targeted test runs, code search (definitions, references, call graphs), git history, checkpoints, log tails and browser checks of your PWAs. See **Section 6**.
- **Remote Access & mobile apps** — reach AI-Prowler from Claude.ai on any phone or browser, plus the phone apps: **Lexi**, **Jobs** (Section 25), **Remote** (Section 26), **Service Desk** (Section 27), **Estimator** (Section 29) and **CRM** (Section 30). A company server also has **HR Admin** and **HR Portal**.
- **Agentic analysis task queue** — schedule recurring or one-off AI analysis tasks (e.g. "check overdue invoices every Monday") that run autonomously and record their findings as learnings. See **Section 10** and **Section 26**.
- **Proactive email alerts** — background jobs (morning briefing, overdue invoices, weather watch, etc.) with independent per-job scheduling. See **Section 17**.

### What's New in 10.0.0

Three new apps, on personal and server installs:

- **Lexi** — your AI-Prowler assistant, in every app and in the AI-Prowler window. She's there from the first start; talk or type. Her own voice and Live Lexi, her moving face, are downloads you start on the **Home** tab, because each is several GB. See **Lexi — your AI-Prowler assistant**.
- **Estimator** — estimates, takeoffs from plans, service jobs measured on a satellite map, quotes and bids. It's on from the start. See **Section 29**.
- **CRM** — customers, leads, marketing and public bids. Turn it on in **Home → 🧭 Set up AI-Prowler → Change my choices**. See **Section 30**.

**Download Lexi's voice (Home tab, new on December 30)** — installs the voice Lexi answers with, so she no longer has to use your device's. Live Lexi needs it, and says so before you download it. See **Lexi's own voice** in Lexi's section.

**Updating from 9.7.1 inside AI-Prowler** — an update brings the new files but not the Python packages they need. The first time you open the new version it lists what's missing, for example for DXF drawings in the Estimator, and installs it when you say yes. Then close AI-Prowler and open it again.

### What's New — December 29, 2026

**Lexi and the Estimator on a phone** — what went wrong from a home-screen icon are fixed:
- *"Go to the HR app"*, *"HR employee app"* and *"HR Portal"* all open the **HR Portal**, also for an owner or manager. **HR Admin** opens only when you say *HR Admin*.
- Opened from its home-screen icon, an app has no browser tabs, so Lexi now goes to the other app in the same window. The phone's Back returns to where you were.
- Back in an app after a while, Lexi shows the newest conversation instead of the one from when you left it.
- The Estimator shows **Sign out** at the upper right also when it opened with your Lexi, Jobs or CRM sign-in. It signs you out of the Estimator only, and stays signed out until you sign in there or open it from Lexi again.
- *"Go to the Lexi app"* opens Lexi's own app from any other app, with the same conversation. On a phone she no longer offers the AI-Prowler window, which is a program on the PC.
- **The keyboard's own microphone works as in Claude chat:** it only writes. Tap it to stop and again to go on, as often as you like. The round black **↑** at the bottom right sends. The box grows as you talk and is one line again once it's sent. See **Lexi → Talking with the phone's keyboard**.
- **Lexi stays on top of every app on a company server too.** After AI-Prowler was started again on the server (after an update, for example), she came up over the HR app or the Estimator for a second and was gone, because the server had forgotten her sign-in while the app was still signed in. The server now remembers Lexi's sign-ins over a restart, she uses your other sign-in when one has ended, and she tries again when the connection drops. A sign-in still ends when you sign out, when your password changes, or after 30 days without use.
- **The ✓ above an iPhone's keyboard signs you in**, in every app, the same as Go or Return. Before, it only closed the keyboard.

**Estimator: the Director sees that a job changed** — change the highlights on a job that already has a price, and the Director, the estimate and the quote page say what changed (*12,208 → 10,982 sq ft*) and offer **🔄 Price it again with the new size…**. If you void a quote, the Director asks what you want to do instead of writing the same quote again. See **Changing a job that already has a quote**.

**Estimator: pictures of the job in the quote** — tick **📎 Show the customer these pictures in the quote** where you approve or send it, and the ones you pick go on a page of their own after the quote. See **Pictures of the job in the quote**.

**Estimator: several services and trades in one quote** — **✏️ Edit** on a project now has **Services and trades in this quote**: tick window cleaning beside pressure washing, and the Director leads you to its price. Pages now say *1 service* or *2 trades* for what it really is.

**Estimator: pressure washing shows the real size** — the quote says *10,575 sq ft*, not a bigger number with the 15% for normal dirt in it. The price is the same. On the estimate, small text under the size still says what it's *priced as*. An estimate made before this shows it once it's priced again.

**Estimator: 📐 Measure on the satellite map and on photos** — drag across a sidewalk to see how wide it is, at any zoom. One button then uses that as the width of your highlight. See **Service jobs: measure it on the satellite map**.

**Estimator: the tools over the satellite map slide sideways** — on a phone or in a small window, swipe them, turn the mouse wheel, or tap the **›** at the end where there is more. With the phone on its side each bar is one line, so you see more of the map, and Lexi stays off the tools.

**Estimator: look at the marked-up maps on your phone** — a service job's project page has **🗺 Pictures and maps of the job** near the top. Tap a picture to see it large with your highlights; two fingers or a double tap bring it closer, and a swipe goes to the next one. Field crew on a company server can look too.

**Jobs app: the marked-up maps are on the job** — a job made from an Estimator quote has **🗺 Job maps & pictures** when you open it, so the crew sees which sidewalks to wash. See **Service jobs: measure it on the satellite map**.

**Estimator: a won quote asks about the job** — press **👍 Customer said yes** or **👍 Won**, and it asks if you want a job in the Jobs app, then who the customer is. Someone who isn't on your customer list yet can be created right there, first the customer and then the job. Until then the quote says **Won, but not a job yet**. See **When the customer says yes — customer first, then the job**.

**Trades: the marked-up drawings on your phone** — a project with plans has **🗺 Marked-up drawings**, and its job in the Jobs app has **🗺 Job drawings**: the measured sheets, each trade's approved measurements in a color of its own.

**Estimator: + and − make only the drawing larger** — on an iPhone, tapping **+** quickly enlarged the whole page, buttons and all. While a drawing or a map is open, the page now keeps its size.

**Lexi: the setup only in the AI-Prowler window** — in the apps she never brings the setup up, and **🧭 What do I do next?** is always about the page you're on. On a server where everything was set up, she could answer it with the setup summary.

**Lexi in the Estimator on your phone** — she's now there too when you open the Estimator from its own icon and sign in there, without ever opening her page or the Jobs app. And if the phone's connection is slow to start, she appears as soon as it's there.

**Set up AI-Prowler** no longer guesses how many minutes each step takes.

### What's New — December 28, 2026: service jobs, sign-in and tabs

**Estimator: highlight a service job on a satellite map** — type the address, highlight the sidewalks or the driveway, and the square feet are measured and go into the estimate. The picture stays with the estimate. Service jobs no longer ask for plans, and a screenshot pasted with **Ctrl+V** shows up and stays. See **Service jobs: measure it on the satellite map**.

**Estimator: Price it shows it's working** — the button says **Pricing…** while the price is worked out, and the page then scrolls to it. If something is missing, it scrolls to the message instead.

**Enter signs you in** — in every app, pressing **Enter** in the password box now does the same as the sign-in button (it was missing in the Jobs app and on Lexi's own page). Enter in the name box goes on to the password. The HR Portal no longer signs in twice when you press Enter.

**Lexi opens apps in their own tab** — asked to go to another app, she opens it in a new browser tab and leaves the one you're in open; if it's open already, she goes back to that tab. See **Lexi → Lost on a page? → Every app in its own tab**.

**Service Desk: the page stays where you put it** — a new ticket you're still typing is no longer replaced by the ticket list when somebody else changes a ticket, and a slow answer no longer brings back a page you've already left. A reply you begin while the last change is still being saved stays in its box, and a quick second press is no longer refused as somebody else's change: the buttons wait until the ticket is up to date.

### What's New — December 27, 2026

**Lexi: 🧭 What do I do next? on every page** — in every app and on every tab of the AI-Prowler window. See **Lexi → Lost on a page?**.

**Lexi: Do it for me, Show me, or Just explain** — ask *How do I add a new customer?* and she shows you with her own cursor; she can also do it for you, or just explain it. More than 210 tasks, in every app and in the AI-Prowler window. See **Lexi → How do I …?**.

**Lexi for a new user** — on a new install she says hello, explains in plain words what works without an AI key, and takes you through getting one if you want to ask her anything. See **Lexi → The first time: your AI key**.

**Lexi goes anywhere** — from any app to any app, to every tab, and to and from the AI-Prowler window: *go back to the Jobs app*, *go to AI-Prowler*. Ask for something in the same sentence and she goes there first: *go to the Customers tab and check who owes me*. Her popup stays open or closed as you left it. An app that is open already on the PC AI-Prowler runs on comes to the front as you left it, instead of opening a second time. See **Lexi → Go to …**.

**Lexi in the AI-Prowler window** — the same floating Lexi as in the apps, on every tab, with the same popup. She now looks and works the same everywhere. On a personal PC she needs no internet, subscription or password. See **Lexi → Lost on a page?**.

**Lexi on a company server** — in each app she is the person signed in to that app, with that person's role and scopes, also on a phone or tablet several people share. Someone who only uses the **HR Portal** has her there too (sign out and in once after the update). Many people can use her at once: one shared voice, a separate conversation for each person, and one person's long question no longer holds up the others.

**Fixes** — the Estimator opened from Lexi no longer asks for another sign-in; when it does ask, a personal AI-Prowler asks only for the password and a company server for name and token. Jobs app: **🚫 Cancelled on arrival** lists today's jobs again, a crew reimbursement you marked paid stays on the Mileage tab, and Lexi no longer covers the full-screen map's ✕ button. The Estimator no longer shows an error page the first time it's opened after an update. A setup step goes to its place on the page on a slow PC too. HR apps: when several people clocked in or out, or opened the HR Portal, at the same moment, some of them got an error or were told they weren't signed in, and the clock-in or clock-out wasn't saved; now everyone's is.

**Lexi can replace Claude chat for field crew** (company server) — a crew member no longer needs a Claude, Grok or Muse account. By voice or typing Lexi now also shows them estimates and plans (totals, never costs or margins), tells them their own vacation and sick days, hours, HR tasks, trainings and papers, asks HR for time off, clocks them in and out, and sends HR a message. See **On an AI-Prowler Server** in the Lexi chapter.

**Company servers: install this update soon** — in Claude, Grok and Muse the HR and Estimator tools now follow each person's role, as the apps and Lexi do: other people's HR records are for the owner and managers, and field crew can only look at estimates, without costs.

**Lexi's screen works like Claude chat** — the conversation fills the screen, with one bar at the bottom to type, talk or add a file, and cards to approve right where she asked. It's the same on a phone, on a computer and in the floating Lexi. See **Lexi's screen** in **Lexi — your AI-Prowler assistant**.

**Lexi: photos and files** — tap **+** or the camera and ask about a photo, a PDF, or a Word, Excel or text file. She can save it to a job or a folder once you approve. See **Attach a photo or a file** in the Lexi chapter.

**Lexi: Take me there, and her lips** — after an answer from this guide, **Take me there** opens the tab or app you asked about; it used to open Lexi's own web page when you asked about a tab of the AI-Prowler window, like Links & Analysis. You can also just say "take me there". And with Live Lexi, her lips no longer stand still for whole sentences in a longer answer.

**Lexi: her memory is freed when you close her** — close her pop-up and about half a minute later her voice and Live Lexi are out of this PC's memory. AI-Prowler also checks whether your PC is good enough for Live Lexi before you install it. See **Live Lexi** in the Lexi chapter.

**One AI key in use, and what it costs** — save a Claude, Grok or Muse key and tick **Use** on the one to work with; everything, web searches included, runs on that one. **📊 Cost analysis** shows each kind of work on its own line, the monthly budget has an off switch, and on a server the owner sees **Lexi by person** and can set one limit per person. See **What Lexi costs, and limits for each person** in the Lexi chapter.

**Sales tax and license look-ups cost less** — AI-Prowler finds each state's official pages once, reads them itself and gives the AI only the parts about your trades. It works the same in every state, and an AI web search is the fallback. See **How the sales tax and license look-ups work** in the Lexi chapter.

**AI can make mistakes** — tax rates, tax rules, inspection reviews and license and permit rules now show a warning to check them before you rely on them, with a short reminder on the Home tab, the Estimator Dashboard and under Lexi's chat box. The license in the installer (version 9.1) says the same.

**Backups are with the app they belong to** — the Jobs App (and CRM), Service Desk, HR and Estimator each have their backups beside their own settings, with **⏰ Automatic Backups** for the Jobs App and the Estimator, on and daily unless you change it. Deleting a record no longer makes a copy of the whole database. See **Section 10 → Data Portability** and **Section 29 → Data and backups**.

**Service Desk** — the morning digest isn't sent on a day with nothing to report, and suggestions that are still waiting are no longer emailed again every morning. See **Section 28.1**.

### What's New — December 24, 2026

**Estimator: Civil Construction** — a new trade for storm drain, sewer and water work. It reads the pipe lengths and sizes written on the plans, counts inlets, manholes, headwalls, wyes, bends and plastic drain basins, and checks each line against its stations. See **Section 29 → Civil Construction**.

**Estimator: a check list on the takeoff report** — what still needs a person before you rely on the numbers, with **It's OK…** for what isn't a problem. See **Section 29 → The takeoff report**.

**Estimator: plans** — **📏 Distance** between two points, scales read from the plans (also separate horizontal and vertical ones), sheets named from their title blocks, and many files uploaded at once. A project now stays open while you work through its steps, and its drawings show as pictures.

**Estimator: tax review in any state** — sales tax rules are looked up for the job's ZIP code, and you can say the project's owner is tax exempt. **Spec check** compares a new spec or addendum with your estimate. See **Section 29**.

**Lexi** — her own voice, optional Live Lexi, *Hey Siri, Ask Lexi*, and **My size** (1X to 4X) for the floating Lexi. See **Lexi — your AI-Prowler assistant**.

### What's New — December 18, 2026

**🤝 The CRM is its own app** — the CRM app at **https://your-tunnel-address/crm/** no longer lives inside the Jobs app: the Jobs app has no CRM tab any more, and the CRM app has its own sign-in (the same name and token, kept separately). The CRM still uses the Jobs app's customer list when you use the Jobs app, and works on its own when you don't. It hands a bid to the Estimator only when the Estimator is switched on. See **Section 30 → The CRM app**.

**Licenses, insurance & bonds in AI-Prowler** — enter what your business holds in **🏢 Small Business → 🤝 CRM — Licenses, insurance & bonds**. The Bid Scout checks every bid against it and ranks bids by it; saving re-checks your bids at once. See **Section 30 → Licenses, insurance and bonds**.

**Public bids: "Can we bid?", the bid number, documents in the background** — the CRM app's Public bids page shows how many open bids you're ready for ✅ or missing something for ❌, and what they ask for that you don't have on file. Each bid shows its number (**📋 Copy** it to search the bid site). Getting and reading a bid's documents now runs in the background, so the app — and everyone else on a server — keeps working while it reads. See **Section 30 → Public bids**.

**Service Desk** — the customer chat has a **Chat style** (**Just answer** or **Helpful sales assistant**, with "Sales" sections in your AI context file); **Pre-select** is a list of your online services and products; booking can be switched off; **A banner on top** for the page background; Page look shows a small preview and the file name of your icon and background picture; the Board has a **Closed** column to drop cards on. See **Section 27**.

### What's New — December 10, 2026

**🤝 CRM — Customers, Sales & Marketing** — a phone/browser app at **https://your-tunnel-address/crm/** and 56 `crm_` tools for Claude, Muse or Grok: every customer's history in one place, service requests and follow-ups, leads and deals, group messages and marketing plans, licenses and insurance, where your leads come from, your own **Request-a-bid page**, and **Public bids** found for you by the Bid Scout agent. The **CRM agent** (CRM app → 🤖 Agent) answers new leads fast, rates them, follows up quiet leads and deals, asks happy customers for reviews and sums up your lead sources — with the same Off / Suggest / Auto and Practice controls as the Jobs agent. See **Section 30**.

**CRM on/off switch** — the CRM is now a group in **Settings → 🧩 MCP Tool Configuration** (**CRM (customers, sales, marketing)**) and a choice in the Home page's **🧭 Set up AI-Prowler** (**🤝 Keep in touch with customers and find new work (CRM)**) — the same switch. It starts off on a new install and stays on where the CRM already holds data. Off = no `crm_` tools, the CRM app and Request-a-bid page say it's off, and the Bid Scout doesn't run; your data is kept.

**Lead sources tab and Request-a-bid page** — one card per lead source (Google Business Profile, Nextdoor, Yelp, Thumbtack, Angi, Bark, Porch, Networx, HomeGuide, Houzz, Google Ads and LSA, ServiceChannel and more): what it is, how it charges, how its leads reach the CRM, your numbers, trials with a reminder when they end, spend, and the sign-in kept encrypted. See **Section 30 → Lead sources**.

**Estimator: public bid packages, license & permit review, tax review** — see **Section 29**.

### What's New — December 3, 2026 (v10.0.0)

**🧑‍💻 Coding Tools (Personal installs)** — new tools so Claude, Muse, or Grok can work on code more safely: `apply_patch` (diff-based edits that check context, keep encoding and line endings, fix indentation slips and refuse a Python edit that wouldn't parse), `run_tests` and `tests_for_file` (targeted test runs with a short summary — never the full suite unless you ask; GUI tests in human mode), `find_definition` / `find_references` / `call_graph`, read-only git (`git_status`, `git_diff`, `git_log`, `git_blame`), `checkpoint_files` / `rollback_checkpoint`, `tail_log`, `http_probe`, `pwa_check` and `project_overview`. Every Personal connection now carries a short coding workflow, and a project can pin its own rules in `AI_PROWLER_CODING_NOTES.md`. Not available on a server. See **Section 6.4 → Coding Tools**.

**Edits re-index automatically** — files changed through AI-Prowler's write tools are re-indexed in the background a few seconds later, so searches see the new code without a manual `reindex_file`. See **Section 6.4 → Code Tools — Write-Side**.

### What's New — October 27–28, 2026

**🎫 Service Desk (tickets)** — new, optional, for personal (Solo) and server (team) installs. Customers request service from their phone, every ticket is tracked Open → Closed with one owner and a history, photos and documents ride along, and Claude, Muse or Grok can run it all by chat or voice. Off on new installs — turn it on (or off again) in Settings → MCP Tool Configuration. The Business tab has the phone link with Copy / Email / QR. Watchers on your team are emailed on every change; customers just hear "in progress" and "closed". See **Section 27**.

### What's New — October 21–22, 2026

**AI routing with any AI chat (Jobs app → Route tab)**
- **📋 Copy AI Route for Any AI** — one tap makes a ready-to-paste prompt that plans the day's route (fixed appointment times respected, soft jobs fill the gaps, real drive times). Paste it into Claude, Muse, Grok — any AI chat that has AI-Prowler connected — and watch it work; the route is saved back to the Route tab for you to review and Approve. See **Section 25 → Route**.
- **🗓️ Plan Week with Any AI** — for any week, the AI suggests moving **soft** jobs so jobs near each other are done on the same day. Hard (committed) jobs never move, moves stay on working days and the customer's Preferred Day(s), and **nothing changes until you approve** the moves you want. See **Section 25 → Route**.
- **New setting: Week Plan Distance (miles)** — how close two jobs must be to count as "near each other" for Plan Week (default 5). See **Section 10 → Week Plan Distance (miles)**.
- Each prompt carries a one-time code, so if you have more than one AI-Prowler connected (personal and company server), the chat uses only the one that made it.
- **Voice and chat (Oct 23):** no pasting needed — say or type "Route me for today" or "Plan my week" and the AI runs it; approve in the app or by saying yes after it reads the changes back. See **Section 6.4 → AI Routing with Any AI Chat**.

**Removed: the Claude CLI "🧠 Run AI Route"** — in personal and server mode. It needed the Claude Code CLI and a Claude token per person (a new token could cancel another computer's), ran in the background for minutes with nothing to watch, and could start a second copy of AI-Prowler. Gone with it: the Jobs app's "Connect your Claude account" screens, the Small Business tab's **🧭 AI Route Optimizer Task** / **Set Up On-Demand AI Routing**, and on servers the Admin tab's **🧠 AI Route runner** panel, **🤖 AI Route Token** button and **AI Route** column — **an admin no longer manages any Claude passwords.** AI-Prowler removes the old "AI Route Optimizer (full reasoning)" custom analysis, its Windows task and the saved per-person tokens automatically the first time the new version starts.

**AI analyses always use the AI-Prowler that's already running** — every Autonomous AI Task Queue run (Claude, Grok or Muse, scheduled or ▶ NOW) talks to this PC's running AI-Prowler and never starts a second copy. It needs remote access (a Bearer Token); if AI-Prowler isn't running when a scheduled run fires, the run starts the normal app and waits, or skips and says why (see **Section 12 → Autonomous AI Task Queue**).

**Jobs app**
- **Version badge** (top-right of the Jobs, Remote, HR Admin, HR Portal and Service Desk apps) — tap it to see whether your phone has the latest app (green) or a newer one is waiting (red — tap again to load it).
- **Route map pull-down bar** now works on a PC: drag it down to make the map bigger, up to make it smaller.
- **"Settings aren't filled out" warning** lists exactly which business settings invoices still need, with a button that opens the Settings card; it disappears once they're saved.
- **Reports → 📅 Net Revenue (after sales tax)** — a calendar-year card: actual + projected net revenue, with sales tax taken off invoiced jobs once and pre-tax estimates left as they are.
- **Recurring jobs and 🔮 projections land on the customer's Preferred Day(s)** — a Weekly "Thursday" customer's next job and every projected visit fall on a Thursday.

**Desktop app**
- **Update downloaded — NOT installed yet**: after Download Update, AI-Prowler offers **🔄 Restart Now** (or Later) and keeps a reminder on the status bar and Home/Server tab until the update is really installed.
- **Setup Center**: new installs get a blinking nudge — first **➕ Add a service**, then **🧭 Set up AI-Prowler**. **Connect your AI** now has two tabs: **Claude Desktop** (free) and **phone / web** (Claude, Grok or Muse via the mobile subscription). The **Scheduled analyses** step says up front that it needs the Claude Code CLI signed in with Claude Pro. The **Crew routes** step no longer installs Claude Code — it explains the any-AI buttons and sets the Plan Week distance.

---

## 2. Installation

### Quick Start

You need a PC with **Windows 11**.

1. Download from the Releases page
2. Double-click and follow the prompts (admin rights required)
3. The installer automatically sets up:
- Python 3.11
- All required Python packages
- Tesseract OCR engine
- Claude Desktop
- Cloudflare Tunnel client (`cloudflared`)
4. Sign in to Claude Desktop when it opens and pin it to the taskbar for quick access if you don't plan to activate mobile.
5. Click the AI-Prowler shortcut on your Desktop. For mobile/web access, click **Start HTTP Server** in the Settings tab — but you first need a license key from the AI-Prowler subscription service.
6. Open Claude Desktop — it will communicate directly with AI-Prowler via the MCP interface. If mobile is activated you will receive an email with a license key and instructions to enable it.
7. On the **Home** tab, click **➕ Add a service** to choose the apps you want, then **🧭 Set up AI-Prowler** for the steps. **Open Lexi** on the same tab if you'd like her to guide you.

> **Note:** When running in mobile mode it is recommended to open Claude, Muse, or Grok via https://claude.ai for all remote access (cell, tablet, web). This prevents having multiple AI-Prowler MCP connectors active simultaneously.

### What the Installer Does NOT Do

No large local AI model is installed or downloaded. The AI interface is Claude Desktop (or Claude.ai for mobile/web) via MCP, which requires no local model. AI-Prowler only runs the small embedding model (~400 MB) and ChromaDB locally; Claude, Muse, or Grok does all the reasoning. Installation typically takes under 10 minutes.

### Install Log

The full installation log is saved to `C:\Program Files\AI-Prowler\install.log`. Useful for diagnosing installation failures.

### First Launch

After install, AI-Prowler opens automatically. Claude Desktop is also installed. On first use:

1. Go to the **Quick Links** tab and click **Launch Claude Desktop**. Verify it shows "AI-Prowler" in the MCP tools panel.
2. In AI-Prowler, go to **Index Documents** and add your first document folder.
3. In Claude Desktop, create a free account, go to Quick Links, copy the Initial Connection test command, paste it, and ask a question about your indexed documents.
4. For mobile or web access, subscribe to Mobile (see Section 8). A free Claude account is enough for one connector, which is all a personal AI-Prowler needs. You need a paid Claude plan to add a second custom connector, such as a company server.

### Launch Script (RAG\RUN.bat)

AI-Prowler is launched via `RUN.bat`, which sets two important environment variables before starting the GUI:

- `PYTHONNOUSERSITE=1` — prevents Python from loading stale package versions from the Roaming site-packages folder.
- `HF_HOME` — sets the HuggingFace cache path explicitly to avoid the Errno 22 / double-backslash bug on some Windows builds.

These are set automatically; no user action is required.

---

## 3. Connecting Claude Desktop via MCP

Claude Desktop connects to AI-Prowler via the MCP (Model Context Protocol) — a standard that lets Claude, Muse, or Grok use external tools and data sources.

### How It Works

The installer automatically writes AI-Prowler's entry into Claude Desktop's configuration file. When Claude Desktop starts, it connects to AI-Prowler and discovers all available tools automatically. No manual configuration is needed.

> **Note:** If mobile is configured, it is strongly recommended to use only mobile access for all MCP (Claude, Muse, or Grok) connections going forward. This prevents two connectors (local Claude Desktop + remote Claude.ai) from being active simultaneously.

### Verifying the Connection

Open Claude Desktop and start a new conversation. You should see a tools indicator showing AI-Prowler is connected. Ask: *"What tools do you have available?"* — Claude, Muse, or Grok will list all available tools. If you see `search_documents` and `get_knowledge_base_overview`, the connection is working.

### MCP Diagnostics Tool

If tools are not appearing or tool calls are failing:

1. Go to **Settings → Claude Desktop MCP**
2. Click **🔬 Run MCP Diagnostics**
3. A scrollable output window shows MCP SDK version, tool count, config validity, subscription cache, and log tail.
4. Click **📋 Copy Output** to copy the full report for sharing with support.

---

## 4. Indexing Your Documents

Before Claude, Muse, or Grok can search your documents, they must be indexed. Indexing extracts text, splits it into chunks, generates embeddings, and stores everything in ChromaDB.

### Index Documents Tab

1. Click **Index Documents**
2. Click **Add Directory** and select a folder containing your documents
3. Check **Include Subfolders** if needed
4. Click **Start Indexing**

Indexing is incremental — on subsequent runs, only new or modified files are processed.

### Supported Operations

- **Add Directory** — index all supported files in a folder
- **Update Index** — re-scan tracked folders for changes
- **Smart Scan** — preview what would be indexed without committing
- **Pause / Resume** — stop mid-index and continue later
- **⏹ Stop** — halt an in-progress index or update cleanly. AI-Prowler finishes the current file, then stops.

### Automatic Purge of Deleted Files

When you delete a file from a tracked folder and run **Update Selected** or **Update All**, AI-Prowler automatically purges that file's chunks from ChromaDB. The vector database stays in sync with your file system — no manual cleanup required.

### Your index improves itself after an update

Some updates change how AI-Prowler cuts your documents into blocks for search. When that happens you don't need to re-index anything:

1. About a minute after you open AI-Prowler, it starts building a new index in the background, next to the one you have. The line at the bottom of the window shows how far it is, for example *Improving search in the background: 62% (you can keep working)*.
2. Search keeps using your current index the whole time.
3. When the new index is complete and has passed its checks, AI-Prowler switches to it. No restart is needed.
4. The old index is removed the next time you open AI-Prowler, once no program has it open.

The new index is made from the text already in your old one, so your files aren't opened again, scanned documents don't go through OCR again, and files on an unplugged drive stay searchable. Learnings and access scopes come along unchanged. If you close AI-Prowler or the PC shuts down, it carries on the next time you open AI-Prowler. It needs some free disk space for a short while; if there isn't enough, it waits. If anything goes wrong, your old index simply stays in use. Details are in `.ai-prowler\logs\index_upgrade.log` in your user folder.

### Corruption Protection — Startup Integrity Check

Every time the AI-Prowler server starts, it runs `PRAGMA quick_check` on the ChromaDB SQLite store (takes under a second). If the index is corrupted, the status check reports **"index corrupted — run reindex_all(purge_first=True)"** instead of dying silently.

When a reindex starts, AI-Prowler writes a crash marker file (`.reindex_in_progress.json`) and deletes it on success. If the server finds that marker on startup, it warns **"previous reindex interrupted"** — the last reindex was killed partway through. Re-run the reindex to fix it.

### Duplicate Path Detection

Tracked folders are always scanned **recursively**, so a folder that sits **inside** an already-indexed folder — or one that **contains** an already-indexed folder — would have every shared file indexed twice. AI-Prowler checks for both whenever a folder (or a single file) is added, in **personal and server mode alike**:

- **Adding to the Index Queue** (Update Index tab) — an **Overlapping Index Path** warning if the folder is inside / contains an already-indexed folder *or* an already-queued one.
- **When indexing registers it for tracking** — a **Duplicate or Overlapping Path** popup (and the same line in the output log).
- **When Claude, Muse, or Grok indexes it** (`index_path`, the only way in on a server) — the warning is in Claude/Muse/Grok's reply, together with the advice to untrack one of the two.
- **In the tracked folder list** — any row covered by another tracked row is shown in **red** (re-checked every time the list reloads, so it clears once you untrack the parent).

These are warnings, not blocks: the folder is still added, because tracking a sub-folder on purpose (e.g. a single file you want watched) is sometimes legitimate. An exact duplicate is simply ignored ("already tracked"); on Windows a different-case spelling of the same folder replaces the old entry.

### Server-Mode Scope Tagging (Business Server Only)

On a Business Server install, every indexed chunk is tagged with a **scope** (`sales`, `office`, `shared`, `private:<user>`, etc.) instead of being routed into a separate physical database. All indexed content lives in one shared knowledge base; the scope tag is what search filters on at query time — see **Section 9 → Scopes** for the full access-control picture. This applies no matter *how* a file gets indexed: manually via **Update Selected**/**Update All**, the File Watchdog's real-time auto-indexing (below), or the Scheduled Task.

**Every tracked directory has exactly one assigned scope**, set from the Update Index tab (**Section 9 → Assigning Scopes to Folders**). From then on, any file placed anywhere inside that directory is tagged with that scope automatically — you never have to think about it file-by-file.

**A directory with no scope assigned is never skipped or blocked** — it indexes normally and defaults to `shared`, visible to everyone. Scope is purely a metadata label applied at index time, not a routing decision that can misfire.

Personal/Home installs are entirely unaffected by any of this — everything simply goes into the single database, with no scope tagging needed since there's only one user.

### Mobile Write Zones — Granting Claude, Muse, or Grok Write Access

Indexing a directory makes its contents searchable. It does not let Claude, Muse, or Grok modify files there. Write access is a separate, opt-in permission you grant per directory.

The tracked-paths listbox shows a write-permission prefix on every row:

- `[W]` — writable. Claude, Muse, or Grok can create, edit, and delete files anywhere inside.
- `[~]` — partially writable. A narrower sub-directory has write access.
- `[R]` — read-only. Claude, Muse, or Grok can search content here but cannot modify any file.

Double-click a row to toggle between read-only and writable.

**Everything in the index is listed here (2026-12-20).** Anything indexed — from Index Docs (even a single file with Smart Scan off, or a run you stopped part-way), from Claude, Muse, or Grok (`index_path`), or by the File Watchdog — gets a row in this list, so it can be refreshed and removed. `reindex_file` only refreshes files that are under a row here; a file in an Access-Only folder is never put into the index.

**🧹 Clean up untracked pieces** (next to Remove Selected) finds pieces of the index whose file is not under any row in this list — for example an old copy of a document from a folder you stopped tracking long ago, or files indexed by an older version. Nothing else shows them, yet search still returns them. It first shows how many pieces there are and from which folders, and removes them only if you click **Yes**. Rows in this list, their files, and the files on disk are never touched. Claude, Muse, or Grok can do the same with `cleanup_untracked_index` (it previews first; `confirm=True` removes). On a server, only the owner or someone with **Can manage users** can run it.

> **Note:** When Claude, Muse, or Grok modifies a file it creates a `.bakN` backup alongside the changed file. This allows you or Claude, Muse, or Grok to roll back to previous versions. After verifying changes work correctly, manually delete `.bakN` files to reduce clutter and free space.

### Access-Only Folders — File Access Without Indexing (Personal mode only)

An **access-only folder** is one Claude, Muse, or Grok can **read** without it ever being **indexed into ChromaDB**: no embeddings, no disk cost, no reindex time, and its contents never show up in `search_documents` results. Claude/Muse/Grok's file tools (`read_file_lines`, `grep_documents`, `list_directory`, …) still work on files inside it. Use it for reference folders or working directories you want Claude, Muse, or Grok to open on request but don't need searchable.

**Rules for adding a folder** (the same everywhere — desktop, Remote app and Claude, Muse, or Grok):

1. **Folders only, always including their sub-folders.** Individual files can't be added — add the folder that contains them.
2. **No duplicates.** A folder that's already on the list is refused ("already an access-only folder").
3. **Nothing already covered.** A folder inside an access-only folder is refused ("already covered by access-only folder …") — it's readable already. So is a folder inside, or equal to, an **indexed** folder ("already readable — it's inside indexed folder …").
4. **Adding a bigger folder is fine.** If you add a folder that contains folders already on the list, it's added and those inner entries are removed ("folded in") since the new folder now covers them. Their write switches aren't changed.

Keeping one entry per area makes it simple to set read or read + write per folder.

**Read access only, by default.** Adding a folder does *not* let Claude, Muse, or Grok change anything there. Write access is a separate switch: each access-only row has the same **[W]** / **[R]** toggle as the indexed folders (see Mobile Write Zones above). The hard blocklist always wins — a blocked system folder stays unreadable even if it's listed here.

**Where to manage them (all three edit the same list, `~/.rag_access_only_dirs.json`):**

- **Desktop:** the **Access-Only Folders** panel on the Update Index tab — **📁 Add…**, **🗑 Remove Selected**, **🔄 Reload List**; double-click a row to toggle write access.
- **Phone / browser:** the Remote Control app's **Perms** tab → **Access-Only Folders** section — type the folder path and tap **Add** (you'll re-enter your Bearer token to confirm), tap **🗑** to remove (instant), and use the switch on a row for write access.
- **Claude, Muse, or Grok:** ask it to "let Claude, Muse, or Grok read C:\Manuals without indexing it" (`grant_access`) or "remove Claude/Muse/Grok's access to C:\Manuals" (`revoke_access`). `list_tracked_directories` shows them in their own **📂 Access-only folders** section.

**Personal installs only.** On an AI-Prowler **Business server** the feature is switched off completely: the Update Index panel isn't shown, `grant_access` / `revoke_access` aren't offered to Claude, Muse, or Grok (and refuse if called), `list_tracked_directories` has no access-only section, and an access-only list left on the server's disk makes nothing readable. To share a folder with your team on a server, index it (`index_path`) and give the right scope access instead.

---

## 5. Agentic RAG — How Claude, Muse, or Grok Uses Your Knowledge Base

This is the core capability of AI-Prowler. Understanding it helps you get the best results.

### The Research Loop

When you ask Claude, Muse, or Grok a question with AI-Prowler connected, Claude, Muse, or Grok follows this pattern automatically:

1. Calls `how_to_use_ai_prowler` to get the recommended search workflow
2. Calls `get_knowledge_base_overview` to understand what's indexed
3. Calls `search_documents` or `multi_query_search` with targeted queries
4. Calls `expand_search_result` if a chunk is cut off at a boundary
5. Calls `read_document` if a full document is needed
6. Calls `search_learnings` to check stored business knowledge
7. Synthesizes a comprehensive answer from all gathered material

### Tips for Best Results

- Ask open-ended research questions — give Claude, Muse, or Grok latitude to investigate.
- Let Claude, Muse, or Grok finish — you'll see multiple tool calls before the answer. This is the agentic loop working.
- Ask follow-up questions — Claude, Muse, or Grok retains context within a conversation.

---

## 6. MCP Tools Reference

AI-Prowler exposes its features to Claude, Muse, or Grok as MCP tools, grouped in this guide by category (§6.4). Which tools are actually *visible* on a given connection isn't a fixed number — it depends on the install's mode and on what the owner has chosen to turn off, as described below.

### 6.1 Which Tools Are Available

Three layers decide whether a tool is available, in this order:

| Layer | Who controls it | What it does |
|---|---|---|
| **1. Mode** | Built into AI-Prowler | Some tools only exist in one mode. Server mode hides developer, unscoped-filesystem, and single-owner tools (§6.2); personal mode hides the one tool that only makes sense with multiple users (§6.2b). Every other tool, including the Job Tracker, Route & Schedule Advisor, and AI Routing families, is available in both modes. |
| **2. Your tool configuration** | The install's owner, in **Settings → 🧩 MCP Tool Configuration** | Turns off whole feature groups (or individual tools) this install doesn't use. Can only remove tools — it can never bring back one that layer 1 hides. |
| **3. Role gates (server mode)** | Built into each tool | A registered tool still checks the caller's role on every call (§6.3, §6.2c) — e.g. who may delete a customer or write outside their personal directory. |

**Seeing the current number.** The MCP Tool Configuration panel shows a live "*N* of *M* tools enabled in *personal/server* mode" line for this install. That line is the authoritative count; this guide deliberately doesn't quote one, because it changes whenever a tool is added or a group is turned off. You can also ask Claude, Muse, or Grok *"What tools do you have available?"* to see exactly what it can call on the current connection.

**Using the MCP Tool Configuration panel.** The panel is folded by default, like the Home page's **🧭 Set up AI-Prowler** panel: its header row always shows a **▸ / ▾** button and the live tool count; click the button to open or close the panel. AI-Prowler remembers whether you left it open. When open, each feature group is one row:

- 🔒 groups (Status & System, Core Knowledge Base & Search, Self-Learning, Email, Agentic Analysis, File & Code Tools) are always on. Click **Details…** to see every tool in the group and what it does.
- Groups with a checkbox (Job Tracker & Routing, SMS & WhatsApp, Service Desk (tickets), CRM (customers, sales, marketing), Estimator, and on a server HR apps) can be turned on or off. Click the checkbox to turn the whole group on or off, or click **Configure…** to pick individual tools. A dash in the checkbox means some of the group's tools are off.
- **Turning a tool off also turns it off in the Jobs App.** The app can't use a tool you've switched off here — for example, turning off *Send an SMS* removes texting from the app too. Every tool the app uses is marked, and you're asked to confirm before turning one off.
- **The Jobs App is optional.** Turn off the whole **Job Tracker & Routing** group and the Jobs App is switched off: anyone who tries to sign in is told the Jobs App is turned off on this AI-Prowler.
- **Job Tracker & Routing, SMS & WhatsApp, Service Desk and the CRM start off on a new install** (personal and server mode). Tick the group and click **💾 Save**, then restart AI-Prowler, to turn it on — or pick it in the Home page's **🧭 Set up AI-Prowler → Change my choices** (the same switch). An install that already uses them — customers or jobs in the jobs database, an SMS provider set up, tickets, or CRM data (leads, deals, requests, follow-ups, timeline entries) — keeps them on when it's updated. **↺ Reset to Defaults** turns them off again (until you Save).
- **The CRM is optional too.** Untick **CRM (customers, sales, marketing)** and, after the restart, Claude, Muse and Grok are offered no `crm_` tools, the CRM app and the Request-a-bid page say the CRM is turned off, and the Bid Scout and license-research agents don't run. Your CRM data is kept. See **Section 30**.
- **HR apps (HR Admin + HR Portal)** — *AI-Prowler Server only.* This one checkbox turns on both HR apps and Claude, Muse, or Grok's HR tools together; it starts **off**. Turning it off closes both apps straight away; the HR tools follow after a restart. See *HR Admin and HR Portal* below.
- Ticking and unticking boxes changes nothing until you click **💾 Save (restart required)**; then restart AI-Prowler — tools are registered at startup, so changes don't apply to a running session. **↺ Reset to Defaults** puts every box back to its default — on, except Job Tracker & Routing, SMS & WhatsApp, Service Desk, CRM and (on a server) HR apps, which default to off; it too is saved only when you click Save.
- **Save changes only your tool choices.** It writes `tool_config.json` and nothing else, and afterwards checks your other settings files (`config.json`, email, remote access, scheduler and analysis settings) — if any of them came out missing or damaged, it puts the previous copy back. The message after saving confirms *"Saved MCP tool choices only — your other settings were not changed."*

Personal and server mode keep separate settings (saved in `~/.ai-prowler/tool_config.json`), so changing one never alters the other.

#### HR Admin and HR Portal (AI-Prowler Server only)

Two phone/desktop web apps for running HR on an AI-Prowler server. Turn them on in **Settings → 🧩 MCP Tool Configuration → HR apps (HR Admin + HR Portal)**. A personal install doesn't have them.

- **HR Admin** (`/hr_admin/`) — for owners and managers: employee records, onboarding tasks, documents, time off, schedules and compliance. Sign in with your **name and AI-Prowler token** (the same ones you use for the Jobs app).
- **HR Portal** (`/hr_portal/`) — for employees: their own profile, pay, time off, schedule, tasks, trainings, documents, company news and messages. Employees sign in with **their own AI-Prowler name and token** — the ones in the server's **Admin** tab.
- **🤖 HR agent** (v9.6.1) — an optional AI assistant that watches HR deadlines, prepares paperwork and drafts answers for HR to approve in HR Admin → **🤖 Agent**. People make every decision about a person, and private details are never sent to the AI. See **§28.6**.
- **Sharing the apps** — on the **Small Business** tab, each app's row has **📋 Copy**, **📧 Email to user** and **📱 QR** (scan the code from your screen with a phone to open the app).

**First-time setup.** The first time HR Admin opens, the **Company Setup** wizard asks for your company details, EIN, payroll and tax registrations, and **Work States** — every state plus DC is listed (hover over a code to see the state's name). The states you pick decide which state registrations and tasks are created.

**Changing your setup later** (for example, you start hiring in another state): open **🧭 Company Setup** — the first item in HR Admin's left menu, or the **Company Setup** card at the top of **Settings**, which also lists your current work states. The wizard opens with your saved answers already filled in and your states already ticked, so change only what you need (tick the new state) and tap **Save Changes** — it's on every step, so you don't have to click through the rest. **Settings → Configure Work States** opens the wizard right at the Work States step. **Back** keeps what you typed, and **Cancel** closes it without saving. Your employees and other settings aren't affected.

Then, in HR Admin → **Settings**:
- **Time Off Policy** — paid days off per year, how many unused days carry over, sick days per year (counted separately), and whether a first-year employee gets a share based on their start date.
- **Paid Holidays** — tick the holidays you pay. Holiday dates are worked out for every year automatically (for example Thanksgiving is the 4th Thursday of November; a holiday on a weekend moves to the Friday or Monday). Paid holidays are never taken off anyone's time-off balance.
- **Backups** — see *Where HR data is kept* below.
- **Who clocks in** (under *Time Clock, Privacy & Location*) — see *Clock in / clock out* below.
- **View All Federal & State Forms** — the federal forms (W-4, I-9, W-2, 941, COBRA, FMLA and more) and the state forms for your work states, each with what it's for, when it's due, and links to the official PDF and instructions. For a state with no income tax on wages (such as Florida) it says there's no state withholding form; for a state not in the library yet, get the form from that state's department of revenue.
- **About the Company**, **Announcements** and **Employee Resources** (handbook, policies, forms) — what employees see on the HR Portal's News, Feed, Documents and HR Handbook pages.

**Every server user is an employee.** Everyone in the server's **Admin** tab with status *active* gets an employee record in HR automatically, linked to their AI-Prowler login — it happens each time HR Admin opens the employee list, and the first time they sign in to the HR Portal. Their name, email and cell phone come from the Admin tab (their home address doesn't — it has its own privacy setting there); HR fills in the rest (title, department, start date, work state, pay, usual hours). No onboarding tasks or welcome emails are created for these records, because the person already works for you — use **+** in HR Admin when you hire someone new, which does start onboarding. It doesn't matter which comes first: if the new hire was already added in the Admin tab (so they have one of these automatic records), **+ New Employee** with the same name turns that record into the proper hire — with their start date, onboarding tasks and welcome email — keeping their AI-Prowler login link.
- An existing employee with the same name is linked, never duplicated. If two records have the same name, HR Admin says so and links neither — open the right one and use **🔗 AI-Prowler login** to link it yourself.
- Renamed someone in the Admin tab (for example after a marriage)? Their record is found again by email and re-linked. In HR Admin, change their name on the record — the old name is kept under **Previous names** on their record, so older paperwork still matches them.
- One AI-Prowler login can be linked to one employee; un-linking it signs that employee out of the HR Portal at once.

**Contractors and other non-employees.** Someone who needs the AI-Prowler server but isn't an employee — a contractor, for example — should not be in HR: no onboarding, time off, pay or HR Portal. Open their record in HR Admin → **⋮ Options** → **Not an employee**. Their record leaves HR (its folder is set aside, not erased), their AI-Prowler login keeps working for everything else, they're never added back automatically (even if renamed), and if they open the HR Portal it tells them it's for employees. Deleting a server user's employee record does the same. To undo it, go to **Settings → Server Users Who Aren't Employees** → **Make an employee**. A contractor's W-9 and 1099 stay with your bookkeeping, not in HR.

**Clock in / clock out.** Not every company tracks time, and many track it only for some people. HR Admin → **Settings → Time Clock, Privacy & Location → Who clocks in**:
- **Everyone** (the default) — every employee uses the HR Portal's Time Clock.
- **Only non-exempt employees** — people whose **FLSA Status** is *Non-exempt* clock in; *Exempt* staff don't. The law requires hours records for non-exempt employees — including salaried non-exempt ones — so FLSA status decides, not salary vs. hourly. If someone's FLSA status isn't set, pay type decides (hourly clocks in, salary doesn't); with neither set, they clock in. Set FLSA status on the employee's record (tap **FLSA Status**). Being paid a salary doesn't by itself make someone exempt — check with your payroll provider or accountant if unsure.
- **Nobody** — no one is asked to clock in or out.

To make an exception for one person, open their record and tap **⏱ Clocks in** → **Required**, **Not required**, or **Company rule**. That row always shows whether the person clocks in and why (for example *Yes · non-exempt* or *No · set on their record*).

If someone forgets to clock in or out, HR can do it for them: open their record → **Attendance** → **Clock in now** / **Clock out now**. It's a real entry in the **Clock In/Out Log**, marked *entered by HR*.

Someone who doesn't clock in sees no Clock In button, hours tile or clock-in instructions in the HR Portal — their **Time Clock** page becomes **Running Late / Out**, because **Running Late** and **Out Today** always work. The server also refuses a clock-in from them. If the rule changes while someone is clocked in, they can still clock out, and earlier clock entries stay in HR Admin's **Clock In/Out Log**. When nobody clocks in, the *Track location on Clock In / Clock Out* switch is greyed out, since there's nothing to track.

**Onboarding paperwork.** HR Admin → **Onboarding** shows a folder for each employee with the onboarding forms, and which are done — saved on the server, so every computer sees the same thing.
- **Forms HR fills in** — *Personal Information & Emergency Contact*, *Emergency Contact*, *Direct Deposit* and *Benefits Enrollment* save straight into the employee's record. For direct deposit only the **last 4 digits** of the routing and account numbers are kept.
- **Forms the employee signs** — *W-4*, *state withholding*, *I-9*, and the *pay rate*, *handbook*, *NDA* and *final sign-off* acknowledgements. The employee fills in and signs the official form (there's a link to the blank form); HR then attaches the signed copy (it's saved in the employee's **Onboarding** documents) or ticks that the signed paper copy is on file. The app never asks for a Social Security number. Keep I-9s together, separate from personnel files.
- Saving a form also ticks the matching onboarding task. A form marked done by mistake can be set back (**Mark not done**).

**What employees see in the HR Portal.** Everything comes from HR Admin — there's no sample content:
- **Feed** and **News** — HR's announcements (employees can mark *I've reviewed this* or RSVP to an event; HR Admin shows who did) plus automatic items: new teammates, work anniversaries and birthdays this month, and paid holidays coming up.
- **Schedule → This Week** — their usual weekly hours (set on their record in HR Admin under **Usual hours**), with approved time off and paid holidays filled in.
- **Time off** — days left, used, sick days left and pending requests, worked out from your Time Off Policy, their start date and their approved requests. HR can add or take away paid or sick days for one person: open their record and tap **🏖 PTO this year** (an optional note records why).
- **Tasks** — tasks HR assigned to them (they mark their own done), plus their own personal to-do list.
- **Trainings**, **Documents** and **HR Handbook** — their real assignments and completions, their own files, and the company resources HR published.
- Their photo, reminders and goals are saved on the server, so they're the same on every phone or computer they use.

**Where HR data is kept.** All HR information is kept on the AI-Prowler server — nothing personal stays in the browser. Each employee has their own folder (for example `EMP-00001_Smith_Jane`) holding their record and their files (pay stubs, contracts, tax and benefit papers, photo…), and company-wide information (settings, announcements, resources) is in a `company` folder. Bank details for direct deposit are kept as **the last 4 digits only** — the full routing and account numbers are never sent to or stored on the server. Changes to pay, deposits, tax filings and compliance records are logged (who changed what kind of record — never the values).
- **Backups** — HR Admin → **Settings → Backups**: choose a backup folder (ideally on another drive), turn backups on, pick daily, weekly or monthly and the time, and how many to keep. Each backup is one complete dated copy of all HR data. **Back up now** makes one straight away and shows whether it worked.
- **Protect the drives** — HR data includes pay and personal details, so turn on **BitLocker** (Start → *Manage BitLocker*) for the server's drive and the backup drive, and save the recovery key somewhere safe.
- **Employee status follows the calendar** — a daily job at 5 am moves each employee along: **Pre-Start → Onboarding** on their start date, **Onboarding → Active** once every onboarding task is completed or waived, and **Offboarding → Terminated** the day after their last day.
- **Terminating someone** (HR Admin → Terminations, or asking Claude, Muse, or Grok) starts the full offboarding: the offboarding tasks are created with their deadlines (system access, the state's final-pay rule, COBRA notice, equipment return, exit interview…), and the employee shows as **Offboarding** while they work their notice — they can still use the HR Portal until their last day. After that they're **Terminated** and the HR Portal no longer lets them in (an open session stops working too). If the last day has already passed, they're Terminated straight away.

### 6.2 Tier A Tool Suppression (Server Mode Only)

The following tools are never registered when AI-Prowler runs in server mode (this table mirrors the `_TIER_A_SUPPRESSED` set in `ai_prowler_mcp.py`):

| Category | Suppressed tools |
|---|---|
| Dev / code execution | `run_script`, `run_script_start`, `run_script_status`, `run_script_kill`, `compile_check`, `check_python_import`, `syntax_check`, `lint_check` |
| Coding tools (v10.0.0) | `project_overview`, `apply_patch`, `run_tests`, `tests_for_file`, `find_definition`, `find_references`, `call_graph`, `git_status`, `git_diff`, `git_log`, `git_blame`, `checkpoint_files`, `list_checkpoints`, `rollback_checkpoint`, `tail_log`, `http_probe`, `pwa_check` — they run code, read and write the host freely, and probe local servers, so they are personal-install-only (see §6.4 → Coding Tools). |
| Host filesystem writes (unscoped) | `list_directory`, `copy_to_backup`, `list_backups`, `restore_backup`, `cleanup_backups`, `cleanup_job_logs`, `reset_write_counter`, `grant_write_access`, `revoke_write_access`, `grant_access`, `revoke_access` — backup/restore/approval-management and access-only-folder tools remain operator/dev-only (access-only folders are a personal-mode feature; see §4 Access-Only Folders). `create_file`, `write_file`, `str_replace_in_file`, `line_replace_in_file`, and `create_directory` are **not** in this list — see §6.2c, they're gated per-call instead of blanket-suppressed. |
| Raw filesystem reads | `read_file_lines`, `grep_documents` |
| Email operator tools | `configure_email`, `send_file`, `list_outlook_accounts` — use personal SMTP credentials or the local Outlook profile, not appropriate for a shared server. `send_learnings_report` is **not** in this category — see the note below. |
| Learnings export/rebuild | `export_learnings_file`, `rebuild_learnings_index` — file-export and destructive index-rebuild operator actions. |
| Agentic analysis task queue | `get_pending_analysis_tasks`, `complete_analysis_task`, `save_analysis_report`, `create_analysis_task`, `list_analysis_tasks`, `delete_analysis_task`, `update_analysis_task`, `queue_single_task`, `get_all_queued_tasks` — the Links & Analysis tab's Common Business AI Analysis / My Custom AI Analyses panels are hidden in server mode's GUI, so the queue these tools drive has no server-mode caller. (Server-mode AI Routing doesn't use this queue — it has its own runner, set up on the Admin tab.) |
| Raw/unscoped SMS inbox | `check_sms_inbox` — reads the local inbox with no per-user filtering (unlike `check_sms_replies`, which uses the per-user-scoped read path). In a multi-user server this would let any employee read every inbound SMS/WhatsApp message company-wide, not just their own. `check_sms_replies` is the server-mode equivalent. |
| Home address (single-owner concept) | `get_home_address` — the Settings tab's Home address field is one street/city/state/zip with no per-user equivalent in a multi-user server; there's no meaningful "whose home address" to resolve for a shared install. `get_route_start_options` is the server-mode, per-crew-member equivalent. |
| File transfer bridge tools | `get_file_download_url`, `get_file_upload_url` — bridge Claude, Muse, or Grok directly to the `/remote/download` and `/remote/upload` HTTP endpoints built into the Remote Control PWA, both of which are themselves personal-mode-only (403 in server mode). |

> **Note:** `send_sms`, `send_email`, `send_alert`, `send_whatsapp`, `send_learnings_report` (user-facing) are **not** suppressed in server mode — they remain available to users via the Tier B role gate.

> **Resolved — `reindex_all` is intentionally open to every role, and that's correct.** Its own source comment confirms this was a deliberate design decision, not an oversight: *"role-based manage_db gate removed — indexing isn't a leak; every tracked path was already admin/owner-created"* (the identical rationale `index_path` uses). It is correctly absent from `_TIER_A_SUPPRESSED`. One clarification worth keeping in mind, though: despite the name pattern suggesting "reindex what changed," `reindex_all`'s default (`purge_first=True`) is a **full wipe-and-rebuild of the entire ChromaDB index** across every tracked directory — the incremental, changed-files-only tool is `update_tracked_directories`, a different tool. Not an access-control concern, just a heavier operation ("may take several minutes") than its name might suggest to someone triggering it casually.

### 6.2b Personal-Mode-Only Tool Suppression (Mirror Gate)

The reverse of §6.2: some tools only make sense once there's more than one registered user, so they're never registered when AI-Prowler runs in **personal** mode:

| Category | Suppressed tools |
|---|---|
| Per-user-scoped SMS replies | `check_sms_replies` — its per-user thread isolation (Mike sees Karen's reply, not Jake's) is meaningless with a single personal-install user. `check_sms_inbox` is the personal-mode equivalent — same underlying data, but with a richer filter set (provider, unread-only, `since_hours=0` for everything ever received) that doesn't need per-user scoping. |

### 6.2c Server-Mode Personal-Directory Write Scoping

Unlike the blanket suppression in §6.2, five write/modify tools use **per-call scoping** instead: `create_file`, `write_file`, `str_replace_in_file`, `line_replace_in_file`, and `create_directory`.

**Personal mode:** fully unrestricted — identical to every prior version. No change.

**Server mode:** every call from every role is checked against `_check_personal_write_scope()`:

| Situation | Result |
|---|---|
| User has a personal (private) directory configured and the target path resolves inside it | ✅ Allowed |
| User has a personal directory configured but the target path is anywhere else — a shared scope, another user's private directory, the job tracker, etc. | 🚫 Denied — "outside your personal directory" |
| User does not have a personal directory configured at all (`private_collection_enabled=False`, or no folder was ever set up in the Admin tab) | 🚫 Denied for **any** path — read-only until an admin sets one up |

This means a field crew member with a personal directory can save their own notes, drafts, or working files there — but cannot touch the job tracker database, another employee's private folder, or any shared company document. A field crew member with no personal directory configured has no write access anywhere, full stop; they can still use every read tool (`search_documents`, `read_document`, etc.).

**Setup:** a personal directory is the same private-collection folder created via the Admin tab's "Set Up Private Folder" flow when adding or editing a user (§6 — Admin Tab). If `Private collection` isn't ticked for a user, or the folder was never created, that user gets no server-mode write access under this feature.

This scoping applies independently of Tier B role gating (§6.3) — even an owner or manager writing from a *server-mode session* is scoped to their own personal directory by this check. (Owners/managers still have unrestricted write access from a *personal-mode* install, e.g. their own PC.)

### 6.3 Role-Based Tool Access in Server Mode (Tier B)

| Tool group | owner | manager | staff | field_crew |
|---|---|---|---|---|
| RAG Search (search, overview, list docs, etc.) | ✅ | ✅ | ✅ | ✅ |
| Field Service (weather, geocode, route, maps, job tracker) | ✅ | ✅ | ✅ | ✅ |
| SMS & WhatsApp (send_sms, send_whatsapp, check_sms_replies, check_whatsapp_replies) | ✅ | ✅ | ✅ | ✅ |
| Self-Learning (record, check, list, update, delete, stats) | ✅ | ✅ | ✅ | ✅ |
| `check_ai_prowler_status`, `how_to_use_ai_prowler` | ✅ | ✅ | ✅ | ✅ |
| `check_tools_status` (field-service health) | ✅ | ✅ | ✅ | ✅ |
| `send_email`, `send_alert` | ✅ | ✅ | ✅ | ✅ |
| `send_learnings_report` | ✅ | ✅ | ✅ | ✅ |
| `index_path`, `update_tracked_directories`, `reindex_file`, `reindex_directory` | ✅ | ✅ | ✅ | ✅ |
| `list_tracked_directories` | ✅ | ✅ | ✅ | ✅ |
| `untrack_directory` | ✅ | ✅ | ⚠️ own dir only¹ | ⚠️ own dir only¹ |

¹ **Two-tier gate for `untrack_directory`:** any role may untrack a path inside their OWN personal directory (no admin flag needed). Outside it — a shared scope, another user's private folder, or general company-wide tracked state — requires the owner, or a manager/staff member with delegated admin rights ("Can manage users" in the Admin tab). A plain manager or staff member without that flag is denied outside their own directory; the flag, not the role name, is what actually grants it.

**Indexing is open to every role.** `index_path`, `update_tracked_directories`, and `reindex_*` have no owner/manager gate — indexing was never the actual confidentiality boundary, since every role's *search* results are already scoped independently (§9 — Scopes). Any authenticated user can trigger indexing on any already-tracked path; a path only becomes tracked in the first place through an owner/manager action in the Admin tab or Index Docs tab, so this doesn't open up arbitrary filesystem access. `untrack_directory` uses the two-tier gate described above — own personal directory (any role) vs. everywhere else (owner or delegated admin). `list_tracked_directories` is gated by **scope**, not role: it never reveals anything beyond shared + the caller's own assigned scopes + their own private folder, so every role sees the list, filtered to what they can already reach.

**`reindex_file` / `reindex_directory` / `reindex_all` — single unified index.** These purge and rebuild against the one shared ChromaDB collection every install uses — there's no separate physical collection per scope to sweep. Each chunk is retagged with its current scope during the rebuild (see §9), so a reindex always reflects whatever scope assignment is in effect at that moment. `reindex_all` calls `reindex_directory()` once per tracked directory and inherits this automatically. Personal mode is unaffected either way — always the single database.

### 6.4 Complete Tool Reference Table

---

#### Agentic RAG — Knowledge Base Search

| Tool | What It Does | Mode |
|---|---|---|
| `how_to_use_ai_prowler` | Returns the recommended workflow and tool sequence. Claude, Muse, or Grok calls this automatically at the start of research sessions. Identical guide body in every mode and role — see its entry under "Status & System" below for why. | Personal + Server |
| `get_knowledge_base_overview` | High-level summary: document count, file types, chunk count, database location, tracked directories. Start here before any research task. | Personal + Server |
| `search_documents` | Primary retrieval tool. Semantic vector search returning raw document chunks with source metadata and similarity scores. | Personal + Server |
| `multi_query_search` | Runs 2–6 search queries in parallel and returns deduplicated results ranked by best similarity. More efficient than multiple `search_documents` calls. | Personal + Server |
| `search_within_directory` | Semantic search restricted to a single directory/case/project — use when you need to guarantee results come only from one folder tree, not the whole index. Tries an exact `parent_directory` match first, falling back to a broader search filtered by `directory_chain`/`filepath`. **Server mode:** the directory filter stacks on top of the caller's scope-based access — a staff/field_crew query never returns chunks tagged with a scope outside their own private/assigned/shared set, regardless of what directory is requested. This is the tool the private-directory isolation regression suite (`test_owner_dir_isolation.py`) is built around — a manager cannot read the owner's private content just by naming the directory. | Personal + Server |
| `expand_search_result` | Fetches chunks immediately before and after a specific result chunk. Use when a result is cut off at a boundary and you need more context. | Personal + Server |
| `read_document` | Reads a full document in sequential chunk order. Best for contracts, manuals, and reports where you need the whole text. | Personal + Server |
| `list_indexed_documents` | Browses all indexed documents grouped by file type, with chunk counts. | Personal + Server |
| `list_indexed_directories` | Directory tree of all indexed content with document counts per folder. | Personal + Server |
| `grep_documents` | Exact text or regex search across tracked files with real line numbers. Use when semantic search returns irrelevant results for code or structured text. | Personal |
| `read_file_lines` | Reads an exact line range from a file. Pair with `grep_documents` — grep locates, this extracts. | Personal |

---

#### Knowledge Base Management

| Tool | What It Does | Mode |
|---|---|---|
| `index_path` | Indexes all supported documents in a folder (or a single file) and optionally adds the path to the auto-update tracking list. | Personal + Server |
| `update_tracked_directories` | Re-scans all tracked paths and re-indexes only new or changed files. | Personal + Server |
| `list_tracked_directories` | Lists every tracked path. Personal mode shows two sections: **📁 Indexed directories (in ChromaDB)** and **📂 Access-only folders (readable, not indexed)**. Each entry shows **[W]** (writable) or **[R]** (read-only). **Server mode:** indexed directories only (no access-only section — that feature is personal-only); gated by scope, not role — every role may call it; filtered to paths within the caller's own accessible scopes. | Personal + Server |
| `untrack_directory` | Removes a path from the tracking list and deletes all its chunks from ChromaDB. Destructive — chunks are gone until re-indexed. | Personal + Server |
| `get_database_stats` | Chunk count, unique document count, and file-type breakdown for the ChromaDB index. Personal mode always covers the whole database. **Server mode:** scoped to the caller's own accessible scopes — every role, including owner, sees only their own private, assigned scope, and shared totals (§9 — no role gets a company-wide-total exception). | Personal + Server |

---

#### Indexing — Reindex Tools

| Tool | What It Does | Mode |
|---|---|---|
| `reindex_file` | Purges and rebuilds the ChromaDB index for a single file right away. Edits made through AI-Prowler's write tools now re-index on their own (see *Automatic re-indexing after edits* in §6.4 → Code Tools), so call this only for a file changed outside AI-Prowler, after `restore_backup`, or when you need the index updated immediately. | Personal + Server |
| `reindex_directory` | Fully purges and rebuilds the index for one tracked directory. More thorough than `reindex_file`. | Personal + Server |
| `reindex_all` | Nuclear option — wipes and rebuilds the entire ChromaDB index from scratch across all tracked directories. | Personal |
| `cancel_indexing` | Stops a running index job cleanly — finishes the current file, then halts. | Personal + Server |
| `indexing_status` | Shows whether an index/reindex is running and its current progress. | Personal + Server |

---

#### Self-Learning Knowledge Base

| Tool | What It Does | Mode |
|---|---|---|
| `record_learning` | Saves a new lesson, fact, client preference, or business insight. Instantly indexed. In server mode the recording employee's name is automatically stamped. | Personal + Server |
| `search_learnings` | Semantic search of the learning store. Claude, Muse, or Grok calls this proactively before answering questions so personal knowledge overrides generic responses. | Personal + Server |
| `list_learnings` | Browses learnings by recency with exact-match filters on category, status, or tag. | Personal + Server |
| `get_learning` | Returns one learning's full record (title, content, context, category, outcome, tags, …) as JSON — read-only. The Remote Control app's Learn tab uses it to fill its Edit form. | Personal + Server |
| `update_learning` | Edits fields of an existing learning — content, confidence, outcome, status, tags. **Server mode ownership:** each employee may only edit learnings they personally recorded; managers may edit any employee's learning but never the owner's; the owner may edit anything. Reading/searching learnings stays fully shared (§ above) — only modification is ownership-gated. | Personal + Server |
| `delete_learning` | Permanently removes a learning from both JSON and ChromaDB. Consider archiving instead. **Same server-mode ownership rules as `update_learning`.** | Personal + Server |
| `get_learning_stats` | Summary statistics: totals by category, source, outcome, and status. | Personal + Server |
| `get_learnings_report` | Returns learnings as formatted text in-conversation (summary, full detail, or titles-only). Works on mobile. | Personal + Server |
| `rebuild_learnings_index` | Rebuilds the ChromaDB learnings index from the JSON data file. Fixes index/data mismatches. | Personal |
| `export_learnings_file` | Exports learnings to a file (JSON pack or spreadsheet). | Personal |
| `send_learnings_report` | Emails a formatted HTML learnings report in one step. Available in server mode with category, date range, and tag filters. | Personal + Server |

---

#### Small Business Action Tools

| Tool | What It Does | Mode |
|---|---|---|
| `get_weather` | Current conditions and multi-day forecast. Uses Open-Meteo and Nominatim — free, no API key. Rain probability ≥ 50% is flagged. | Personal + Server |
| `geocode_address` | Converts a street address to GPS coordinates via Nominatim / OpenStreetMap — free, no API key. | Personal + Server |
| `get_home_address` | **New.** Returns the owner's configured home/business address (Street, City, State, ZIP) from Settings → Home address, formatted as a single string — resolves "my address," "the shop," "home" before a routing or geocoding call, most commonly right before `optimize_route()` or `geocode_address()`. | Personal only — see §6.2. The server-mode, per-crew-member equivalent is `get_route_start_options` (§6.4 → Route & Schedule Advisor). |
| `optimize_route` | Solves the Traveling Salesman Problem for a list of job stops using real street routing via OSRM. Returns stops in optimal order with estimated arrival times. | Personal + Server |
| `build_maps_url` | Generates a tap-to-navigate Google Maps (or Apple Maps) URL with all stops pre-loaded in optimized order. Splits into multiple leg links for routes over 9 stops. | Personal + Server |
| `read_job_spreadsheet` | Reads job data from AI-Prowler's job tracker database — the same data the Jobs PWA App's Board/Jobs/Database tabs show. Supports date filtering to show today's or a specific day's jobs. **Server mode, `Jobs_Schedule` sheet only:** field_crew see only rows where `Crew / Technician` matches their own name — the same filtering the Jobs PWA App applies to their view; owner, manager and staff see every row. `field_crew` has no access at all to the `Settings`, `Services_Pricing`, `Quotes`, or `Invoices` sheets. Doesn't apply to the `Customers` sheet (stays fully readable for `send_email`/`send_sms` lookups) or to anyone on their own per-employee database file — those rows already belong to them by construction. | Personal + Server |
| `update_job_spreadsheet` | Updates a row in the job tracker after a job is completed — status, invoice number, duration, actual amount, etc. — the same edit a person could make from the Jobs PWA App's Database tab or an edit form. Auto-backs up the database before writing. **Server mode:** rejected if the row isn't assigned to you (`Jobs_Schedule`, `TimeLog`, `Route_Planner`); `field_crew` is locked out of `Settings` and `Services_Pricing` entirely, and out of pricing/status master fields on `Customers` (Frequency, Standard Quote, Discount, Net Price, Status, Total Jobs Completed, Lifetime Revenue) even for their own customers. Owner, manager, staff and anyone on their own per-employee file are unrestricted. | Personal + Server |
| `get_working_days` | Returns the **Working Days** setting (e.g. `Mon,Tue,Wed,Thu,Fri`) — the days multi-day jobs are worked and routed. Read-only and open to every role, so field crew (who can't read the Settings sheet) get the same working days on their Calendar as the office. See **Section 10 → Multi-day jobs and Working Days**. | Personal + Server (all roles) |
| `get_sheet_columns` | **New.** Returns a sheet's full ordered column list, plus any dropdown-backed columns (e.g. Customers' `Frequency`), so an edit form can show every field a row could have — including ones empty on that particular row — rather than only the fields already populated. Powers the Jobs PWA's row-edit form. | Personal + Server |
| `check_tools_status` | Field-service health check. Reports which action tools are ready to use and which need configuration (SMTP, database path, routing APIs). **Server mode:** the dev-tools/file-editing section reflects the caller's actual availability — most dev tools (code execution, backups, `list_directory`) are unavailable in server mode; the write/edit tools show a live check of whether the caller currently has a personal directory configured. | Personal + Server |

---

#### Job Tracker — Record Creation

Before these tools existed, `update_job_spreadsheet()` could only edit an existing row — there was no way to add a brand-new customer, job, quote, invoice, setting, or pricing entry at all. Each of these always appends a new row and auto-assigns the next ID in that sheet's own numbering (`CUST-####`, `JOB-####`, `QTE-####`, `INV-####`); none of them ever edits an existing row.

| Tool | What It Does | Mode |
|---|---|---|
| `create_job` | Appends a new row to `Jobs_Schedule`, auto-assigning the next `JOB-####`. **Requires an existing `CustomerID`** — a job can no longer be created for a customer that doesn't exist yet (`create_customer` first, then pass the `CustomerID` it returns). Unlike `update_job_spreadsheet`, creation is not restricted to a crew member's own existing jobs, since a brand-new row has no prior owner to check against. | Personal + Server (all roles) |
| `create_customer` | Appends a new row to `Customers`, auto-assigning the next `CUST-####`. | Personal + Server (all roles) |
| `create_quote` | Appends a new row to `Quotes`, auto-assigning the next `QTE-####`. Does not compute totals/tax/discount — pass the amounts you want written directly. | Personal + Server (all roles) |
| `create_invoice` | Creates an invoice for a job and links it back (writes the new `InvoiceID` onto the job's `Jobs_Schedule` row) — the missing step between a priced job and `email_invoice()`/`text_invoice()`, neither of which can create one. Any price/description override you pass is written back onto the job row too, so the job listing stays in sync. Refuses to run if the job is already invoiced (one invoice per job). **Server mode:** a restricted role may only invoice jobs assigned to them; owner/manager unrestricted. | Personal + Server |
| `create_setting` | Appends a new key/value row to `Settings`. Fails if the key already exists (use `update_job_spreadsheet` to change an existing key). | **Server: staff/manager/owner only** — company-wide configuration, not per-job data a field_crew member would create. Personal: unrestricted. |
| `create_service_pricing` | Appends a new priced service line to `Services_Pricing` (e.g. "Window Cleaning — $150 flat"). The `Service Code` you supply is the row's own key and must be unique. | **Server: staff/manager/owner only.** Personal: unrestricted. |

---

#### Job Tracker — Record Deletion

By design, almost nothing in AI-Prowler deletes a row — the standard pattern is to retire a record (e.g. set a customer's Status to Inactive) rather than remove it, so history stays intact. These six tools are the deliberate, narrow exceptions, each gated by a two-step confirmation (`confirm=True` required; a first, unconfirmed call only returns a preview of what would be deleted and changes nothing). **No copy of the database is made before a delete** (since 2026-12-26), so a delete can't be undone by itself: the way back is an automatic backup, which also puts everything else back as it was then. Keep ⏰ Automatic Backups on, and use 🗄️ Backup Now before a big clean-up.

| Tool | What It Does | Mode |
|---|---|---|
| `delete_customer` | Permanently deletes a customer **and every row that references them** (Jobs, Invoices, Quotes, TimeLog entries, route stops). Requires the customer to already be Status = Inactive — there is no way to delete an Active customer in one call. | **Server: staff/manager/owner only.** Personal: unrestricted. |
| `delete_job` | Permanently deletes a job. Requires Job Status = Cancelled. A Completed job can **never** be deleted through this tool, under any confirm value — it's linked to invoicing/accounting history and must stay in the database permanently. Cascades to any TimeLog entries and route-stop rows the cancelled job had. | **Server: staff/manager/owner only.** Personal: unrestricted. |
| `delete_quote` | Permanently deletes a quote, any status (not just Declined). No cascade — nothing else references a quote by foreign key. | **Server: staff/manager/owner only.** Personal: unrestricted. |
| `delete_service_pricing` | Permanently deletes a Services_Pricing entry. No cascade — Jobs and Invoices always copy their own Service Type/amount at creation time rather than linking back to the price list. | **Server: staff/manager/owner only.** Personal: unrestricted. |
| `delete_route` | Permanently deletes an **entire day's route** (every stop for a given date), not one stop at a time — the whole-route sibling of `delete_route_stop`. | Personal + Server, crew-scoped: a field_crew member may delete a day's route only if every stop on it is their own. |
| `delete_route_stop` | Permanently deletes a single `Route_Planner` stop. No status pre-condition, no cascade. | Personal + Server, crew-scoped: a field_crew member may delete a stop only on their own route. |

---

#### Job Tracker — Billing Variants, Reminders & Mileage

| Tool | What It Does | Mode |
|---|---|---|
| `text_invoice` | Sends an SMS notification for an invoice — amount due, plus a payment link if enabled in Settings → Small Business. Text alone can't carry the actual formatted invoice document; use `email_invoice` for that. Mutually exclusive with `email_invoice` by design — bill through one channel, not both. | Personal + Server |
| `email_receipt` | Emails a payment-received receipt (not an invoice) after a customer pays by cash, check, or other offline method — a thank-you / proof-of-payment, not a bill. | Personal + Server |
| `text_receipt` | Same as `email_receipt`, sent via SMS. | Personal + Server |
| `find_stale_customers` | Lists Active customers who haven't had a Completed job in `days_threshold` days (default reads Settings → "Stale Customer Reminder Days," 60 if never set) — or have never had one at all — most-overdue first. "Last serviced" comes from actual job history, not the Customers sheet's hand-maintained field. Powers Reports → Customer Reminders. | **Server: owner only.** Personal: unrestricted. |
| `send_customer_reminders` | Sends a check-in/reminder message to specific customers found by `find_stale_customers` — by email or SMS, using each customer's own contact info on file. Nothing messages a customer automatically; this is the explicit, reviewed send step. Greets by the actual person (First Name / On-Site Contact), not the account name. | **Server: owner only.** Personal: unrestricted. |
| `get_daily_mileage` | Estimates miles driven on a given day, computed from real GPS points already captured at clock-in/clock-out (not continuous background tracking — a browser PWA can't do that reliably, especially iOS Safari). Sums OSRM driving distance between consecutive clock-out → clock-in GPS pairs; legs with a missing GPS point are skipped and listed separately rather than guessed. | Personal + Server |

---

#### SMS & WhatsApp Tools

These tools enable two-way SMS and WhatsApp communication between field crew, registered server users, and customers from the job tracker's Customers records (the same list shown in the Jobs PWA App). `check_sms_inbox` and `check_sms_replies` are mode-exclusive — see §6.2 and §6.2b — because they answer the same underlying question ("what's come in?") with different scoping that only makes sense in one mode or the other.

| Tool | What It Does | Mode |
|---|---|---|
| `check_sms_configured` | **New.** Lightweight check for whether an SMS provider (Twilio, SignalWire, or Vonage) is configured — returns exactly `"✅ SMS configured"` or `"❌ SMS not configured"`. Backs the Jobs PWA's SMS-dependent buttons, same pattern as `check_email_configured` (§ Email Tools). | Personal + Server |
| `send_sms` | Sends an SMS message to a registered user (from users.json) or a job tracker Customer record (the same Customers list shown in the Jobs PWA App). If neither matches, falls back to your own saved personal contacts (`save_contact`) — server mode: your own contacts only, never a coworker's. Provider-abstracted: works with Twilio, SignalWire, or Vonage. **The old email-to-SMS carrier-gateway fallback (vtext.com, txt.att.net, etc.) has been removed** — see the note below. In server mode, the sending employee's identity is stamped in the thread log. | Personal + Server |
| `send_whatsapp` | Sends a WhatsApp message via the Twilio WhatsApp Business API. Same three-tier recipient lookup as `send_sms` (registered users → job tracker Customer records → your own saved contacts). Works worldwide — no carrier gateway issues. Server mode: sender identity stamped in the thread log, same as `send_sms`. | Personal + Server |
| `check_sms_inbox` | Reads the entire local SMS/WhatsApp inbox (populated in real time via the `/sms-webhook` and `/whatsapp-webhook` endpoints) — every inbound message from any sender, not just people you've texted. Filterable by provider and unread-only; `since_hours=0` returns everything ever received. Personal mode only — it has no per-user scoping, so it's suppressed in server mode to prevent one employee from reading everyone's messages. | Personal |
| `check_sms_replies` | Checks for inbound SMS replies, scoped to threads **you personally sent** — in server mode, Mike sees only Karen's reply, not Jake's or Bob's. Server mode only — with a single personal-install user this attribution is meaningless, so `check_sms_inbox` covers personal mode instead. | Server |
| `check_whatsapp_replies` | Checks for inbound WhatsApp messages. **Server mode:** scoped to threads you personally sent — same per-user isolation as `check_sms_replies` (it no longer delegates to `check_sms_inbox` internally, which would have bypassed that scoping entirely). | Personal + Server |
| `list_sms_consents` | Lists SMS opt-in records captured via the `/consent-signup` website widget, kept in sync with STOP/START replies. Filterable to currently-opted-in only, or a time window. See §11 → SMS Consent Capture. | Personal + Server |
| `delete_sms_consent` | Permanently deletes a consent record by phone number or record ID — for CCPA/GDPR-style removal requests. Distinct from an opt-out (STOP), which marks a record inactive but keeps it. | Personal + Server |

**SMS Setup (Personal Mode):** Tell Claude your Twilio (or SignalWire/Vonage) Account SID, Auth Token, and from-number. Claude calls `configure_sms` once and credentials are saved. For inbound messages, configure your Twilio phone number's webhook URL to point to `https://your-tunnel-domain/sms-webhook`.

**SMS Setup (Server Mode):** Configure SMS credentials directly in the AI-Prowler GUI under **Settings → SMS Configuration**. The webhook endpoints `/sms-webhook`, `/whatsapp-webhook`, and `/consent-signup` are registered automatically when the HTTP server starts.

**SMS Recipients:** Recipients are resolved by name or partial match against:
1. Registered server users in `users.json`
2. Customers in the Customers sheet / `Customers` table (by Phone)

> **The free email-to-SMS carrier-gateway approach has been removed.** Earlier revisions of this guide (and the `Customers` sheet's `Cell Carrier`/`SMS Gateway` columns, described below) documented `send_sms` as able to fall back to a carrier's email-to-SMS gateway (e.g. `@vtext.com`, `@mypixmessages.com`, `@txt.att.net`). That path is gone — those gateways are being shut down industry-wide (AT&T's is already gone; Verizon's is mid-shutdown through 2027) and were unreliable even while active (spam filtering, no delivery confirmation, no two-way replies). `send_sms` now requires a real SMS provider — Twilio, SignalWire, or Vonage — configured in Settings → SMS / Text Messaging. The `Cell Carrier` and `SMS Gateway` columns on the Customers sheet are vestigial as far as `send_sms` is concerned; they are not read by the current implementation.

---

#### Email Tools

Most email tools are personal-mode only, but `send_email` and `send_alert` are also available in server mode to all roles. See Section 6.5 for SMTP setup instructions.

| Tool | What It Does | Mode |
|---|---|---|
| `configure_email` | Saves SMTP credentials so Claude, Muse, or Grok can send email. Auto-detects provider from email domain. Called once; credentials persist. | Personal only |
| `check_email_configured` | **New.** Lightweight check for whether SMTP email is configured — returns exactly `"✅ Email configured"` or `"❌ Email not configured"`, safe for exact-match parsing. Backs the Jobs PWA's Email Invoice button (enabled/dimmed before the user taps it). | Personal + Server |
| `send_email` | Sends a plain-text email. Optional file attachment from any tracked directory. In server mode uses the server's SMTP config with employee Reply-To header. Resolves a name-only `to` in order: Customers sheet, registered users (`users.json`), then your own saved personal contacts (`save_contact`) as a final fallback. The Customers-sheet lookup reads the one shared job database — same behavior in both modes. | Personal + Server (all roles) |
| `send_alert` | Fires a quick one-line alert email — subject auto-generated from the message. Great for voice-commanded notifications from the field. | Personal + Server (all roles) |
| `send_file` | Sends any tracked file as an email attachment. Auto-generates subject from filename if not specified. | Personal only |
| `send_learnings_report` | Emails a formatted HTML learnings report. Available in server mode with expanded filters. | Personal + Server |
| `list_outlook_accounts` | **New.** Lists every email account configured in the local Microsoft Outlook installation, so `send_email`'s optional `from_account` argument can target a specific one (e.g. "email the Torres invoice from my Yahoo account, not my work email") instead of always sending from the default. Only meaningful when the Outlook backend is active. | Personal only |

> Both SMS and email now have a matching "is this configured?" pre-check tool — `check_sms_configured` (§ SMS & WhatsApp Tools) and `check_email_configured` above — both return the same `"✅ … configured"` / `"❌ … not configured"` shape so the Jobs PWA can enable or dim a send button before the user taps it, rather than letting them tap something that's guaranteed to fail.

---

#### Write Zone Management (Personal Installs Only)

| Tool | What It Does | Mode |
|---|---|---|
| `grant_write_access` | Adds a directory to the write-zone allowlist so Claude, Muse, or Grok can create and edit files there. The directory must already be in the read allowlist. | Personal |
| `revoke_write_access` | Removes a directory from the write allowlist. Read access is unaffected. | Personal |
| `grant_access` | Adds a **folder** (always including its sub-folders) to the access-only list — **readable** by Claude, Muse, or Grok, never indexed. Refuses files, duplicates, and folders already covered by an access-only or indexed folder; a folder containing access-only folders folds them in. Does not grant write access (use `grant_write_access` for that, which accepts access-only folders). Hidden and refused on a server. | Personal |
| `revoke_access` | Removes a directory from the access-only list; Claude, Muse, or Grok can no longer read it through that list. Hidden and refused on a server. | Personal |

---

#### Code Tools — Write-Side (Personal + Server, Server Scoped to Own Directory)

All write operations are protected by four independent layers: read allowlist, writable allowlist, hard blocklist, and per-session circuit breaker. In server mode, a fifth layer applies to `create_file`, `write_file`, `str_replace_in_file`, `line_replace_in_file`, and `create_directory`: writes are scoped to the caller's own personal directory only, and denied entirely for users without one configured (see §6.2b). The remaining dev/backup-management tools (`copy_to_backup`, `restore_backup`, `list_backups`, `list_directory`, `reset_write_counter`, `grant_write_access`, `revoke_write_access`, `grant_access`, `revoke_access`, `cleanup_backups`, `cleanup_job_logs`) stay fully suppressed in server mode (§6.2).

| Tool | What It Does | Mode |
|---|---|---|
| `create_file` | Creates a new file. Fails if the file already exists. **Server mode:** scoped to the caller's own personal directory only — denied entirely for users without one configured. | Personal + Server (own dir) |
| `write_file` | Overwrites an existing file. Auto-backs up to `.bakN` before writing. **Server mode:** scoped to the caller's own personal directory only. | Personal + Server (own dir) |
| `str_replace_in_file` | Surgical in-place edit: replaces one unique occurrence of `old_str` with `new_str`. Requires exact whitespace match including indentation. Use `dry_run=True` to preview the diff before committing. 1000× cheaper than a full file rewrite for large files. **Server mode:** scoped to the caller's own personal directory only. | Personal + Server (own dir) |
| `line_replace_in_file` | Replaces a range of lines by line number. Zero text-matching ambiguity — works on any file regardless of encoding or Unicode. Always pair with `read_file_lines` first to confirm exact line numbers. Last resort when `str_replace_in_file` fails (e.g. whitespace or Unicode differences make an exact match impractical). **Server mode:** scoped to the caller's own personal directory only. | Personal + Server (own dir) |
| `create_directory` | Creates a directory and any missing parents. Idempotent. **Server mode:** scoped to the caller's own personal directory only. | Personal + Server (own dir) |
| `list_directory` | Lists the immediate contents of a directory: files, subdirectories, and backups. Read-only. | Personal |
| `copy_to_backup` | Takes a manual snapshot of a file as `.bakN` without modifying the original. | Personal |
| `list_backups` | Lists all backups for a given file with timestamps and sizes. | Personal |
| `restore_backup` | Overwrites the active file with the contents of the specified backup. | Personal |
| `cleanup_backups` | Finds and optionally deletes backup files. Always run with `dry_run=True` first to preview. | Personal |
| `cleanup_job_logs` | Deletes old `run_script_start` job files from `~/.ai-prowler/jobs/`. **Note:** as of Oct 2026, files older than 48 hours are auto-deleted on every server startup — this tool is now only useful for manual cleanup of newer files. Always run with `dry_run=True` first. | Personal |
| `reset_write_counter` | Resets the per-session 20-write circuit breaker so large editing sessions can continue without restarting the server. | Personal |
| `list_writable_directories` | Personal mode / server-mode owner+manager: full write-zone and read-zone allowlist. Server-mode staff/field_crew: only their own personal directory's read/write status — not the company-wide list. | Personal + Server |

**File Edit Escalation Order:** For code on a Personal install, use `apply_patch` first (see *Coding Tools* below) — it checks the surrounding lines, keeps the file's encoding and line endings, and corrects a uniform indentation slip, so it avoids most of the problems below. Otherwise use `str_replace_in_file` (exact match). If it fails due to whitespace, Unicode characters, or complex indentation making an exact match impractical, use `line_replace_in_file` with `read_file_lines` to confirm line numbers first.

**Automatic re-indexing after edits (v10.0.0).** `create_file`, `write_file`, `str_replace_in_file`, `line_replace_in_file`, `apply_patch` and `rollback_checkpoint` now queue the edited file for re-indexing. A background thread re-indexes it about 3 seconds after the last edit to that file (a burst of edits re-indexes once), using the database's single writer thread, so the HTTP server is never blocked — the v7.0.0 deadlock that removed auto-indexing can't come back. Each tool's reply ends with an **Index:** line: *queued — re-indexes automatically in ~3s*, or *not in an indexed folder — nothing to re-index* for access-only and untracked folders. `grep_documents` and `search_documents` therefore see your edits within seconds. `restore_backup` and changes made outside AI-Prowler still need `reindex_file`.

---

#### Dev Tools (Personal Installs Only)

Tools for code verification, comparison, and script execution. Suppressed in server mode.

**Verification tools (check code without running it):**

| Tool | What It Does | Mode |
|---|---|---|
| `compile_check` | Byte-compiles a Python file to catch syntax errors. Equivalent to `python -m py_compile`. | Personal |
| `check_python_import` | Imports a Python module in a separate process to catch load-time errors that `compile_check` misses (NameError, ImportError, bad module-level references). | Personal |
| `syntax_check` | Multi-language syntax checker. Supports Python, JavaScript, TypeScript, C, C++, Go, Java, Perl, Ruby, PHP, Bash, Verilog, SystemVerilog, VHDL. | Personal |
| `lint_check` | Multi-language linter — catches unused imports, undefined names, and style issues. Uses pyflakes (Python), tsc (TypeScript), go vet (Go), ghdl -a (VHDL). | Personal |
| `diff_files` | **New.** Compares two text files and returns a unified diff Claude, Muse, or Grok can read directly — verify what `str_replace_in_file` just changed, compare a file to an older `.bakN` backup, or confirm a fix before running tests. Both files must be under a tracked directory (or be `.bakN` backups of one). | Personal |
| `compare_documents` | **New.** Lists every wording change between two revisions of a long PDF, Word or text document (specs, project manuals, contracts, addenda). See *Comparing two revisions of a document* below. | Personal |

**Comparing two revisions of a document (`compare_documents`):**

Ask for example *"What changed between Spec rev A.pdf and Spec rev B.pdf in my Bids folder?"* or *"Did they put addendum 2 into the new spec correctly?"* The files must be in a tracked or access-only folder. It is built for specs of 1,000 pages and more.

- **Only revisions of the same document.** Two different documents are refused, because comparing them would only give noise.
- **Wording:** sections are matched by their number (07 52 16, Article 5, 3.2) and compared sentence by sentence. New page breaks, line wrapping, page headers and page numbers don't count as changes. Money, dates, numbers, standards and words such as shall, may and not are flagged.
- **Tables** are compared cell by cell: *Corners / Spacing: 6 inches → 4 inches*. A PDF table without ruled lines is compared as text.
- **Pictures and drawings** are compared by how they look. You get the old and new one side by side with the differences boxed in red, and the assistant can look at them and say what changed.
- **Addenda:** each instruction is checked. Does the section exist and are the quoted words really there? Was it carried out in the new revision? Which changes does no addendum mention? With only an addendum and no new revision, it is checked against the old document. An instruction that can't be read into exact words is marked *check by eye*.
- **You get** a summary with the most important differences first, then every change with section, paragraph and page. A full report with every change marked is saved in `Documents\AI-Prowler\Comparisons`; double-click it to open it in your browser.
- **It asks before remembering.** At the end you are asked whether AI-Prowler should remember the changes. Only on a yes is a short summary saved to your learnings.
- Every sentence of both files is counted, and the result says whether the count adds up. Scanned pages are read with OCR and named, because small differences there can be reading mistakes. Word's automatic list numbers aren't stored as text, so they aren't compared.
- A long scan can take several minutes. If the assistant says it is still working, ask again a little later.

**Which tool for which question:** `compare_documents` finds *what changed*. In the Estimator, the **Spec check** on the estimate page (`est_spec_check`) also shows what the change does to that estimate's price. Search (`search_documents`, `multi_query_search`) finds what else mentions the same material. Search alone can't list changes: it finds passages about a subject and doesn't notice small edits or missing text.

**Execution tools (actually run scripts and programs):**

| Tool | What It Does | Mode |
|---|---|---|
| `run_script` | Runs a script synchronously and returns combined stdout+stderr. Previews the first 50 lines of the script before executing. Best for short scripts under ~60 seconds. Never elevated. | Personal |
| `run_script_start` | Launches a script as a background job and returns a `job_id` immediately. Also previews script content before launching. Use for long-running tasks (full test suites, builds) that would time out the MCP connection. Default timeout: 30 minutes. | Personal |
| `run_script_status` | Checks the status of a background job and returns a tail of its log output. Status values: `running`, `completed`, `failed`, `timeout`, `killed`. Call repeatedly to poll progress. | Personal |
| `run_script_kill` | Terminates a running background job and all its child processes. Updates the manifest to `killed` and returns the final log tail. | Personal |

> **Tip:** Use `run_script` for quick one-off executions. Use `run_script_start` + `run_script_status` for anything that takes more than a minute — including the full test suite. Pass pytest filters via the `args` parameter: `tests/test_sms.py -v --tb=short`. For ordinary targeted test runs, `run_tests` (below) is simpler.

---

#### Coding Tools (Personal Installs Only — v10.0.0)

Tools that let Claude, Muse, or Grok work on a code project the way a careful developer does: get oriented, understand the code before changing it, protect the files, make the edit safely, and prove it works. They are in the always-on 🔒 **File & Code Tools** group and are never registered on a server (§6.2). The code lives in `coding_tools.py`.

**Get oriented**

| Tool | What It Does | Why it helps |
|---|---|---|
| `project_overview` | One call that shows the project's version, git branch and changed-file count, folders, top-level modules (size, entry points, one-line purpose), scripts, test groups — and the project's rules file (`AI_PROWLER_CODING_NOTES.md`, or `CLAUDE.md`). The folder you give it is remembered for the code-search tools. | Claude, Muse, or Grok starts every session knowing nothing about the project. This gets it up to speed in one step and puts your rules in front of it every time. |

**Understand the code before changing it** (these read the files on disk, so they never see stale index data)

| Tool | What It Does | Why it helps |
|---|---|---|
| `find_definition` | Where a Python or JavaScript function, class or variable is defined, with its signature and first docstring line. Accepts `Class.method`. | Finds the real code instead of guessing from search results. |
| `find_references` | Every place a name is used: Python (names, attributes, imports, keyword arguments — comments and strings skipped) plus whole-word matches in `.js`, `.html`, `.bat`, `.iss`, `.json`, `.md` and `.css`. | Changing a function without seeing every caller is the most common way an AI breaks code. Run this before changing a signature or behaviour. |
| `call_graph` | The project functions a Python function calls, and who calls it — up to three levels. | Shows how far a change will spread before it's made. |
| `git_log` / `git_blame` | Recent commits (or one file's history), and who changed a range of lines, when, and in which commit, with the commit messages. Read-only. | Explains *why* code looks the way it does, so a deliberate workaround isn't "fixed". |
| `git_status` / `git_diff` | Branch, last commit and changed files; and the actual changes (one file or the whole repo, staged, or against a commit). Read-only. | Lets the AI summarize exactly what it changed instead of working from memory. |

**Protect the files**

| Tool | What It Does | Why it helps |
|---|---|---|
| `checkpoint_files` | Saves a snapshot of up to 50 files (with a name and note) under `~/.ai-prowler/checkpoints/`. Works with or without git. | `.bakN` backups cover one file at a time; a multi-file change needs one undo. |
| `list_checkpoints` | Lists saved checkpoints, newest first. | |
| `rollback_checkpoint` | Restores a checkpoint's files (all, or the ones you name). Each current file is backed up to `.bakN` first and the normal write allowlist applies. `dry_run=True` shows what would change. | |

**Make the edit**

| Tool | What It Does | Why it helps |
|---|---|---|
| `apply_patch` | Edits a file with a standard unified diff (lines out, lines in, with 2–3 lines of context). The context is checked against the file, so a stale view fails cleanly instead of editing the wrong place. Keeps encoding, BOM and CRLF/LF exactly. If every line of a change is off by the same number of spaces (the tool-call indentation bug), it detects and corrects it and says so. Refuses a `.py` edit that would stop the file parsing (`allow_syntax_errors=True` overrides it). All changes apply, or none. Backup first; `dry_run=True` previews the diff. | Replaces most `str_replace_in_file` / `line_replace_in_file` retries and protects against leaving a file broken. |

**Prove it works**

| Tool | What It Does | Why it helps |
|---|---|---|
| `tests_for_file` | Ranks the test files most likely to cover a source file (by name, imports and mentions), optionally narrowed to one function, and suggests the `run_tests` call. | Picks the right tests instead of guessing. |
| `run_tests` | Runs only the pytest files or tests you name and returns a short summary: pass/fail counts, failing test names, the first failure's traceback, and the time taken. Runs from the project root with a throwaway test database (`AIPROWLER_TEST_STATE_DIR`), like `run_tests.bat`. **Refuses a full-suite run** unless `full=True` — use that only when you ask for the full regression. GUI end-to-end tests (`tests\gui_*e2e*`) run in **human mode** (`--human`: visible browser, slowed clicks, key-by-key typing) unless `human=False`. | Fast, readable feedback after every change, without the 45-minute full run. |
| `tail_log` | The end of one of AI-Prowler's own logs — `mcp` (mcp_server.log), `startup`, `audit`, `stdio`, `hang`, `install` — with an optional filter (e.g. `error|traceback`) and "last N minutes". | Passing tests don't prove the live server works; the log shows what really happened. |
| `http_probe` | Calls an endpoint on this PC (`localhost` / `127.0.0.1` only) and reports the status, time, content type and the start of the body. `auth="local"` adds this install's own token without showing it. | After a change to an HTTP handler (`/jobs/`, `/remote/`, `/pwa-api`, `/health`), confirms it answers. |
| `pwa_check` | Opens a localhost page in a hidden Chromium browser (Playwright) and reports uncaught JavaScript errors, console errors and warnings, failed requests and 4xx/5xx responses, plus a screenshot saved under `~/.ai-prowler/pwa_checks/`. Can click one element first. | Catches PWA bugs that only show in a browser — like the backslash-in-`onclick` bug — before you open your phone. |

**The coding workflow.** On a Personal install, Claude, Muse, or Grok is told at every connection to work in this order: `project_overview` → `find_references` / `call_graph` → `checkpoint_files` for risky changes → `apply_patch` → `syntax_check` → `tests_for_file` → `run_tests` (targeted only) → `http_probe` / `pwa_check` / `tail_log` where they apply → `git_diff` to report. Your learnings and the project's rules file override this list. The same guide is in `how_to_use_ai_prowler()` under **CODING TOOLS**.

**The project rules file.** Put an `AI_PROWLER_CODING_NOTES.md` (or `CLAUDE.md`) in the project's top folder with the rules every session should follow — for example "never run RAG_RUN.bat", "run only targeted tests", "add new files to the installer". `project_overview` shows it at the start of every session.

> **Requirements:** git on PATH for the git tools; pytest for `run_tests`; Playwright with Chromium (`pip install playwright` then `playwright install chromium`) for `pwa_check`. Each tool says clearly if what it needs is missing.

---

#### Status & System

Two different status tools — know which to call:

- **RAG broken?** → `check_ai_prowler_status`
- **Email/SMS/routing not working?** → `check_tools_status`

| Tool | What It Does | Mode |
|---|---|---|
| `check_ai_prowler_status` | RAG engine health check. Verifies ChromaDB connectivity, embedding model status, and chunk count — always shown to every role, a basic health signal. The tracked-paths list (real folder/file names) is still shown only to owner/manager in server mode; staff/field_crew still get the health check, just without that section. (Note: this is a role gate, unlike `list_tracked_directories`, which is scope-gated — the two tools' tracked-paths sections are gated differently.) | Personal + Server |
| `how_to_use_ai_prowler` | Returns the recommended Agentic RAG workflow and tool-call sequence. Call at the start of any new research session. **The main guide is identical across every mode and role** — deliberate, so a conversation with two connectors attached (e.g. a personal install and a company server) can't have Claude, Muse, or Grok conflate "not available on this connector" with "doesn't exist at all." Server-mode caveats (dev tools, code-aware retrieval, file-editing scoping, agentic analysis) are written inline in the guide text itself, present for every reader. Only the "THIS CONNECTION" footer varies — computed live per caller, including their personal-directory write status. | Personal + Server |

---

#### Contractor & Job Tracker Tools (Personal + Server)

| Tool | What It Does | Mode |
|---|---|---|
| `log_time_entry` | Clocks in or out for a job — the same action available from the Jobs PWA App's Clock screen. Records start/stop times and computes duration in the TimeLog sheet of the job tracker database. Requires an exact, unambiguous job match — an identifier matching zero or multiple jobs is rejected rather than guessed. **Server mode:** rejected outright if the job isn't assigned to you (`Crew / Technician` column) — checked before any TimeLog entry is written, not just stamped afterward. Owner, manager, staff and anyone on their own per-employee database file are unrestricted. The `Crew / Technician` field is then stamped with the caller's own name, and a new `Logged By (User ID)` column tracks ownership — you can only clock out an entry you personally opened, and one teammate's open shift never blocks another's on the same job. | Personal + Server |
| `email_invoice` | Reads the Invoices sheet and emails a branded HTML invoice directly to the customer — the same invoice the Jobs PWA App can email from its own Invoices screen. **Server mode:** rejected if the invoice's job isn't assigned to you (cross-referenced against `Jobs_Schedule`'s `Crew / Technician` column, since Invoices has no crew column of its own). Owner, manager, staff and anyone on their own per-employee database file are unrestricted. | Personal + Server |
| `schedule_next_recurring_job` | Auto-creates the next recurring job entry (weekly, bi-weekly, monthly, quarterly) after a job is marked complete. Requires an exact, unambiguous job match — a `job_identifier` matching zero or multiple jobs is rejected with a candidate list rather than guessed. Accepts a `when` argument in **both** modes — `"today"` (default if omitted, in both modes), `"tomorrow"`, `"yesterday"`, `"this_week"`, `"next_week"`, `"any"` (no date restriction), or an explicit `"YYYY-MM-DD"` — to scope which jobs are searched by date. **Server mode:** field_crew only search jobs assigned to them (`Crew / Technician` matches their own name); owner, manager and staff search every crew's jobs. | Personal + Server |
| `get_ar_aging_report` | Generates an Accounts Receivable aging report from the Invoices sheet, broken into Current / 1–30 / 31–60 / 61–90 / 90+ day buckets. | Personal + Server |
| `save_contact` | Saves or updates a personal contact (phone and/or email) so future `send_sms` / `send_email` calls can resolve them by name. Merges with any existing saved fields rather than overwriting. **Server mode:** each user gets their own separate file (`contacts_cache_<user_id>.json`) — genuinely private, not a shared company address book; the confirmation message shows exactly which file it saved to. | Personal + Server |
| `get_sms_thread` | Returns the full two-way conversation thread with a contact — both outbound and inbound messages in chronological order. **Server mode:** only shown if you personally last sent to this contact — threads are keyed by phone number company-wide, so this prevents seeing another employee's conversation just by naming their contact. | Personal + Server |
| `list_sms_contacts_with_replies` | Lists all contacts you've texted recently, with unread inbound reply counts highlighted. **Server mode:** scoped to threads you personally sent — same per-user isolation as `check_sms_replies`. A brand-new user with no thread history yet sees everything until they send their first message. | Personal + Server |
| `get_board_updates` | **New.** Returns every row changed since a given timestamp (`WHERE last_edited_at > ?`) — the live-update polling query behind the admin Job Board (§10 → Job Board), meant to be called on a ~60-second interval so the board reflects crew activity without a manual refresh. Returns raw JSON, not a formatted digest — built for a UI to render into cards. **Server mode:** field_crew only receive `Jobs_Schedule` rows assigned to them; `field_crew` gets no access at all to Settings, Services_Pricing, Quotes, or Invoices via this path either. | Personal + Server |

---

#### Mileage Tracker Tools (Personal + Server)

The IRS business-mileage log behind the Jobs app's **Mileage** tab, **Database → 🚗 Miles**, and the Reports mileage card — and what Claude, Muse, or Grok use when you simply *say* "I drove to Home Depot for ladders, 12 miles." Every role can use them; **field crew see and change only their own trips** (the server enforces it). Every trip records date, destination, a specific business purpose, and miles (IRS Pub. 463); every edit needs a reason and is kept with who and when; trips are never deleted, only removed (void) with the reason. See **Mileage tracker (business miles for taxes)** below for how the app uses them.

| Tool | What It Does | Mode |
|---|---|---|
| `get_mileage_log` | The log for a date range as JSON: trips (from → to, miles, purpose, vehicle, business / commute / personal, reimbursable, edited / corrected / removed flags), days that need a fix (missing clock-out or location), vehicles, the IRS rate table, week and year-to-date totals, reminders due, and your crew-reimbursement status. Days whose jobs or clock times changed since they were built are rebuilt first. Owner/manager/staff can filter by driver. | Personal + Server, crew-scoped |
| `build_mileage_log` | Builds or rebuilds a day's trips from clock-ins: home (or the company location) → each job in clock order → home. **Settings → Route Origin Mode** decides the commute rule (*Jobs Only* = home office, home legs are business; *Company Location* = home ↔ company is commute). With a date range it **backfills** past days from existing clock-ins — `preview=true` (default) shows counts and writes nothing; owner/manager only. Hand-edited, locked, and submitted/paid trips are never overwritten. | Personal + Server, crew-scoped |
| `add_mileage_trip` | Logs any business trip — supplies, bank, estimate, client meeting, repairs, training — from form fields, Start/End GPS points, odometer start/end, or free text (`text="Home Depot for ladders, 12 miles, round trip"`). With text it reads the trip back (📝) and saves only on confirmation; if something's missing it says what (❓ miles or a start place, a specific purpose). Miles left blank are calculated from the places. Round trips save as two legs. Owner/manager/staff can log for a crew member (`for_crew`). | Personal + Server, crew-scoped |
| `update_mileage_trip` | `action="edit"` changes miles, from/to, purpose, date, vehicle, business/commute/personal, category, times, parking, tolls, or notes (reason required); `"void"` removes a trip from totals (kept in the record); `"split"` inserts a stop (a supply run between two jobs turns one leg into two); `"history"` shows every change. Locked months and submitted/paid reimbursements can't be changed. | Personal + Server, crew-scoped |
| `fix_mileage_gap` | Fills a missing clock-out (dead phone, forgot to clock out) with the time you left and a reason — recorded on the time entry — then rebuilds that day; the affected trips are marked corrected. | Personal + Server, crew-scoped |
| `job_cancelled_on_arrival` | The customer cancelled at the door: records a short visit at the job so the drive there still counts as a business trip (purpose "<customer> – cancelled on site"), marks the job **Cancelled** with a note, and rebuilds today's mileage. Field crew only for jobs assigned to them. | Personal + Server, crew-scoped |
| `manage_vehicles` | Vehicles by **VIN** (17 characters, check digit verified): `add` (business-owned, or a crew member's own car — its trips are reimbursable, not the business deduction), `update`, `retire`, `odometer` (start-of-year, end-of-year, or spot reading — the IRS asks for total yearly miles per vehicle), `set_default` (your usual vehicle), `set_day` (the vehicle you drove today). Field crew can add only their own crew-owned car. | Personal + Server, crew-scoped |
| `get_mileage_report` | Business and commute miles by driver, vehicle, and month; the **deduction** at the IRS standard rate for each rate period (2026: 72.5¢ Jan–Jun, 76¢ Jul–Dec) plus parking and tolls; **crew reimbursement** owed / submitted / approved-unpaid / paid; the **Form 4562 Part V** sheet per business vehicle (business, commute, other personal, total from odometer); and **IRS record checks** (missing purpose or vehicle, late entries, missing odometer readings, 5+ business vehicles used the same day). | Personal + Server, crew-scoped |
| `export_mileage_log` | The IRS mileage log as **PDF** (summary, deduction by rate period, reimbursement status, Form 4562 sheet, record checks, then every trip), **Excel** (Trips, Summary, Reimbursement, Vehicles sheets), or **CSV** (one row per trip). `deliver="file"` saves it next to the job database in `Mileage_Exports`; `"email"` sends it as an attachment to `email_to` (e.g. your accountant); `"download"` is what the Jobs app's ⬇ buttons use. | Personal + Server, crew-scoped |
| `mileage_reimbursement` | Crew reimbursement for business driving in a crew member's own car, per pay period (weekly, every 2 weeks, or monthly), at the IRS rate plus parking and tolls. `status` (current period + history; owner/manager also get the approval queue), `submit` (refused while a day needs a fix), `approve` (fixes the amount), `return` (with a note — trips reopen for edits), `paid` (date, method: check / cash / payroll / transfer, reference — trips lock), `list`, and `statement` (PDF; file / email / download). Submitted and approved trips can't be changed; **nobody can approve, return, or pay their own**; every status change is kept with who and when. | Personal + Server; approve / return / paid owner + manager only |
| `review_mileage_log` | **AI mileage review** of a date range — finds logged miles more than 25 % off the approved route, trips that don't match odometer readings, unusually long legs for the distance (missed stop, detour, bad GPS), duplicate trips, job trips on days nobody clocked in, one vehicle used by two drivers the same day, vague purposes, trips with no vehicle, commute legs misclassified for Route Origin Mode, trips edited long after the date, and paid reimbursements changed afterwards. Each finding has an id and, where safe, a proposed fix. **Changes nothing.** | Personal + Server, crew-scoped |
| `apply_mileage_review_fix` | Applies ONE review finding the user agreed to (`action="accept"`) through the normal audited edit, with the reason "AI review: …" — or dismisses it for good (`"dismiss"`), so it isn't raised again. | Personal + Server, crew-scoped |
| `mileage_settings` | `get` (tracking on/off, rate table, locked periods, pay period, reminders); owner/manager: `set_enabled` (same as Database → Settings → Mileage Tracking Enabled; off = the app never asks anyone for miles and adds no new trips to the log, route miles still show, the tabs stay, logged trips are kept), `set_rate` (cents per mile from an effective date, e.g. the 2027 rate), `lock` / `unlock` a month (`2026-09`) or year (`2026`) — a locked period can't be edited, removed, added to, or rebuilt, `set_period` (reimbursement pay period), `set_reminder` (gaps / weekly / pay_period / odometer on or off). Anyone: `reminders` (what's due for you now). | Personal + Server; changes owner + manager only |

> **By voice or chat:** "Log a bank deposit at Chase, 6 miles", "Change yesterday's Home Depot trip to 14 miles — I took a detour", "My phone died at Norwoods, I left at 3:30", "The Smiths cancelled when I got there", "Submit my mileage for October", "Approve Sam's mileage", "Review October mileage and fix the obvious problems", "Email my 2026 mileage log to my accountant". Claude asks for anything missing and confirms before anything is approved, paid, or fixed. *Not tax advice — your accountant confirms how to claim mileage.*

---

#### Route & Schedule Advisor

Everything the Jobs PWA's **Route** tab buttons call — building, reordering, re-planning, and approving a day's route — plus the tools behind letting Claude, Muse, or Grok reason through a day's stop order itself rather than using the built-in nearest-neighbor heuristic.

| Tool | What It Does | Mode |
|---|---|---|
| `build_daily_route` | The Route tab's full route builder: finds every job scheduled on a date (optionally one crew), geocodes any missing addresses and writes the coordinates back onto the job row, orders the stops (by TSP-optimized order from a given `origin`, or by each job's own Start Time if no origin is given), and writes the result into `Route_Planner` — replacing whatever was there for that day/crew. Runs a pre-flight savings check when an origin is given: if reordering would save 10+ minutes of drive time, it stops and asks for confirmation (`accept_reorder=True`) before committing. Surfaces GEOCODING FAILED / LATE ARRIVAL / SCHEDULE OVERLAP warnings without blocking the write. | Personal + Server |
| `suggest_route_schedule` | The Route tab's "Get AI Suggestion" button — a free, instant, deterministic scheduling heuristic (not a live LLM call): splits hard-committed jobs from soft (placeable-anywhere) jobs, builds a geographically sensible order, then repairs it so hard jobs never violate their own committed order, chains real OSRM drive times through the day, and applies the daily lunch pause wherever it lands. Writes straight into `Route_Planner`, same storage path as manual route-building. | Personal + Server |
| `apply_route_order` | Writes a **caller-reasoned** visit order into `Route_Planner` — the "let something that can actually think about the day decide the order" alternative to `suggest_route_schedule`'s heuristic. Runs the exact same timeline engine (real drive times, lunch pause, hard/soft violation checking), so the result looks and behaves identically either way; the only difference is who chose the order. Get the day's real numbers first via `get_route_drive_matrix()`, reason through the order, then call this. | Personal + Server |
| `get_route_drive_matrix` | Returns a real drive-time/drive-distance matrix (minutes and miles) between every geocoded job scheduled on a date — one OSRM `/table` call — for something doing its own reasoning about visit order to work from before calling `apply_route_order`. | Personal + Server |
| `reorder_route_stop` | Moves one stop to a new position within its own day's route (the Route tab's drag-and-drop / ▲▼ buttons), then **re-plans the whole day** in the new order using the same timeline engine as `build_daily_route` — every stop's arrival time is recomputed, not just the moved ones, so moving a stop and moving it back always returns exactly the same times. | Personal + Server, crew-scoped |
| `replan_route_day` | Re-plans a day's stored route **in its current order** — recomputes every arrival time, the lunch pause, and every warning after a job's own schedule (Start Time, Duration, Hard/Soft type) was edited elsewhere, without changing the visit order itself. | Personal + Server, crew-scoped |
| `approve_route_schedule` | The Route tab's "Approve — Allows Email & Link Viewing" button — records the route as approved. Approval is a pure flag: it allows emailing the route and pins its tap-to-navigate link so it is viewable on the Jobs and Calendar pages. It NEVER changes any job's Start Time / End Time — a job's window always stays as the customer settings. | Personal + Server |
| `unapprove_route_schedule` | The exact inverse of `approve_route_schedule` — fully undoes approval: clears the approval flag, unpins the route link (Jobs/Calendar stop showing it), and revokes email eligibility. Rebuilding a route also clears its approval — a rebuilt route is experimental until re-approved. | Personal + Server |
| `email_route_now` | Emails the currently-approved route (stop order + arrival times + tap-to-navigate link) for a date/crew right now, on request — the manual counterpart to Settings → "Email Route On Approve", and it works even when that setting is Disabled. Only an approved route can ever be emailed: an unapproved route reports "Email is only allowed for approved routes — approve the route first" instead of sending. **Server mode:** a field_crew caller can only email their own route; owner/manager/staff may email any crew's. | Personal + Server, crew-scoped |

---

#### AI Routing with Any AI Chat — 📋 Copy AI Route & 🗓️ Plan Week

*(New 2026-10-22.)* The Jobs app's **📋 Copy AI Route for Any AI** and **🗓️ Plan Week with Any AI** buttons build a ready-made prompt that you paste into **any AI chat that has AI-Prowler connected** — Claude, Muse, Grok — on your phone or computer. The chat does the reasoning *in front of you* and saves the result back through these tools. No Claude Code CLI, no per-user Claude token, no background run, and nothing to set up on a server. (These replaced the old Claude CLI **🧠 Run AI Routing** button and its tools — `start_ai_routing`, `poll_ai_routing`, `get_route_start_options`, `start_cli_signin`, `submit_cli_signin_code`, `cancel_cli_signin`, `save_my_cli_token` — which were removed on 2026-10-22.)

Every prompt carries a one-time **code** (`RT-XXXXXX` for a day's route, `WK-XXXXXX` for a week; good for 24 hours). If you have more than one AI-Prowler connected — for example your personal one and your company server — the chat checks the code against each one and uses **only** the AI-Prowler that made it, so a route can never land on the wrong computer.

**Just say it — by voice or by typing (2026-10-23).** You don't have to paste anything. In any AI chat with AI-Prowler connected, say or type **"Route me for today"**, **"Plan tomorrow's route"** or **"Plan my week"** and the AI makes the prompt itself (`get_ai_route_prompt` / `get_week_plan_prompt`) and does its steps in the same chat. A spoken or typed request is treated exactly like the Jobs app's buttons. To approve, either use the Route tab as usual **or say yes in the chat** — the AI first reads back what will change (the route, or each suggested move) and only approves after a clear yes; you can also approve just some moves ("move Crabby's but not the Norwoods"). Replies are kept short because you may be driving and listening. Every other Jobs and Remote tool works the same way by voice or text ("Put JOB-4095 on hold", "What time am I at each stop today?"). For HR (server mode), the owner and managers can have the AI look up, add and update employees, start a termination, list and complete HR tasks, check documents, run HR backups and reports, and look up state rules and forms (the `hr_*` tools). **Everyone** can ask about and do what is their own with the six `hr_my_*` tools below. Everything else in the HR apps (approving time off, attendance, schedules, announcements and the rest) is done on the HR app screens.

**Your own HR things (AI-Prowler Server, 2026-12-27).** For every employee with a server sign-in, whatever their role, in Lexi, Claude, Grok or Muse. They only ever work on the signed-in person's own record, by the same rules as the HR Portal, and stop when the HR apps are off, the record is closed, or the person is marked *Not an employee*.

| Tool | What it does | Try saying |
|---|---|---|
| `hr_my_time_off` | Vacation and sick days left this year, and your requests with HR's answers | "How many vacation days do I have left?" |
| `hr_my_time_off_request` | Asks HR for time off: vacation, sick, personal, bereavement or unpaid; whole or half days. HR still approves or declines it. Days you already asked for aren't sent twice. To take a request back, use the HR Portal | "Ask for next Friday off" |
| `hr_my_hours` | Whether you're clocked in, this week's hours and your last shifts | "How many hours do I have this week?" |
| `hr_my_clock` | Clocks you in or out for the working day (a job's clock is separate) | "Clock me in at work" |
| `hr_my_info` | Your manager, usual hours, how often you're paid, HR tasks, trainings and papers. Never the amount, bank details or pay stubs | "Is there anything I still have to do for HR?" |
| `hr_my_message` | Sends HR a message in your name; the answer comes in the HR Portal | "Ask HR when the holiday schedule comes out" |

| Tool | What It Does | Mode |
|---|---|---|
| `get_ai_route_prompt` | The **📋 Copy AI Route** button: builds the prompt that plans one day's route (same reasoning steps as before — hard appointment times respected, soft jobs fill the gaps, real drive times) with a new `RT-` code. The Settings values the plan needs are written into the prompt, so it also works for field crew. Nothing is planned or written here. **Server mode:** a field_crew caller always gets their own day; a blank crew means the caller's own day. | Personal + Server |
| `confirm_route_code` | Step 1 of a pasted prompt: answers **MATCH** (this AI-Prowler made the code — use it for every step) or **NO MATCH** (try your other AI-Prowler connector). Read-only. | Personal + Server |
| `apply_route_order` *(with `route_code`)* | When a pasted prompt saves the route it passes its code, and AI-Prowler **refuses** a code that is unknown, expired, for another date or crew, or a week code — so a prompt can only change the day it was made for. | Personal + Server |
| `get_week_plan_prompt` | The **🗓️ Plan Week** button: builds the prompt for any week (pick any day in it) with a new `WK-` code. | Personal + Server |
| `get_week_plan_data` | Everything the chat needs for that week: each job, whether it may move and to which days, the booked minutes per day, and the **nearby pairs** — jobs on different days within the *Week Plan Distance (miles)* setting of each other. | Personal + Server |
| `propose_week_moves` | Saves the chat's **suggested** moves. Every move is checked: soft jobs only (hard/committed times never move), not closed / in progress / paused / multi-day, never into the past, only onto a working day and one of the job's (or customer's) **Preferred Day(s)**, date only (the time window is kept). Moves that break a rule are rejected with the reason. **No job changes here.** | Personal + Server |
| `get_week_proposal` | The Jobs app's **📥 Check for suggestions**: the newest suggestion waiting for approval for that week (and crew). Read-only. | Personal + Server |
| `apply_week_moves` | **✅ Approve selected**: moves the ticked jobs to their suggested dates. Each move is checked again first — a job that changed since the AI looked is skipped, never forced. Then route each day as usual. | Personal + Server |
| `dismiss_week_proposal` | **Dismiss**: closes the suggestion without moving anything. | Personal + Server |

#### Agentic Analysis Tools (Personal; the task tools also on a Server for owner + managers)

These tools power the **🧠 AI Analysis Tasks** section in the Links & Analysis tab. On an AI-Prowler Server (2026-11-02) the task tools (create / list / update / delete, and saving a report) are for the owner and managers — a manager sees only their own tasks — and the chat-run tools (`get_pending_analysis_tasks`, `complete_analysis_task`) aren't offered, because a server runs every task itself.

| Tool | What It Does | Mode |
|---|---|---|
| `create_analysis_task` | Defines a new recurring or one-off custom task from a plain-language request — the same thing the "+ New Custom Analysis" GUI dialog builds. **Day-granularity scheduling only for weekly/biweekly/monthly** — `schedule="daily"` additionally supports `daily_start_time`/`daily_end_time`/`daily_times_per_day` for N evenly-spaced runs per day; weekly/biweekly/monthly remain day-granularity only, and `schedule_day_of_week` can pin the run to a specific weekday. Enforces the same 25-task cap as the GUI dialog (`MAX_CUSTOM_TASKS`). | Personal |
| `list_analysis_tasks` | Lists the FULL custom-analysis task definition list (`custom_analysis_tasks.json`), up to 25, regardless of due date — with an `is_due` flag per task. Complements `get_pending_analysis_tasks`, which only shows tasks that have already been queued into the run queue (`pending_tasks.json`). Strictly read-only; never modifies or queues anything. | Personal |
| `get_pending_analysis_tasks` | Returns tasks from `~/.ai-prowler/pending_tasks.json` that are **due right now** — `status == "pending"` AND `is_queue_entry_ready()`. Due-filtered: a recurring task queued ahead of its `next_due` date stays hidden until that date arrives (it remains in the queue, it just isn't "ready" yet). One-shot entries (`schedule: "none"`) are always ready once queued. If the queue has items but none are due yet, says so explicitly rather than implying the queue is empty. | Personal |
| `queue_single_task` | **New — replaces the removed `sync_due_tasks_to_queue`.** Queues exactly one custom task for immediate execution regardless of its scheduled `next_due`, without touching any other task in the queue. Idempotent — a task already pending/ready is skipped. The queue is populated manually only (there is no bulk "sync everything currently due" tool anymore); this is the tool for "run this one now." | Personal |
| `get_all_queued_tasks` | **New — replaces part of the removed `sync_due_tasks_to_queue`'s use case.** Returns EVERY item currently in the queue, regardless of whether it's due yet, so the user can see what's scheduled to run in the future — not just what `get_pending_analysis_tasks` would surface right now. | Personal |
| `complete_analysis_task` | Marks a queued task as done for this run. **Unified re-arm:** one-shot entries (`schedule: "none"`, built-in or custom) complete permanently. Recurring entries — **built-in and custom behave identically by design** — instead have `next_due` advanced and `status` reset back to `"pending"`, so the SAME queue entry re-arms itself and resurfaces automatically once next_due arrives, rather than requiring a manual re-queue. Anchors to the original due date, not the completion date; for custom tasks the source definition in `custom_analysis_tasks.json` is kept in sync. | Personal |
| `delete_analysis_task` | Removes a task from chat. Accepts either a custom definition's `task_id` (deletes the definition AND any linked queue entries) or a single queue entry's `task_id` (removes just that instance, leaving a recurring definition intact). | Personal |
| `update_analysis_task` | Edits an existing custom task's label, prompt, schedule, first_due, output options, or scope_dirs from chat — only the fields you pass are changed. Uses the same `update_task()` logic as the GUI editor, including correctly recomputing `next_due` when schedule, first_due, or the daily-time fields actually change. Built-in tasks aren't editable this way; they have no standalone definition. | Personal |
| `save_analysis_report` | Saves a full analysis as a Word document (`.docx`) to the configured report folder. Default: `~/Documents/AI-Prowler_tasks_reports`. | Personal |

> **Note — stale tool name removed:** earlier revisions of this guide (and this section) referenced `sync_due_tasks_to_queue`, which pushed all due custom tasks into the run queue automatically. It was fully removed from the codebase once the real usage model turned out to be "the user adds tasks to the queue manually only, no auto-syncing." `queue_single_task` (queue one specific task now) and `get_all_queued_tasks` (see everything queued, due or not) cover what it did. If you have an older prompt or script that calls `sync_due_tasks_to_queue`, it will fail — switch to one of these two.

---

#### Data Portability & Backup

Full detail, decision table ("which one do I want?"), and the Small Business tab's own panel: **§10 → Data Portability — Export, Backup, Restore.**

**Who can use these in server mode:** the owner, managers and staff. Field crew are always refused — an export, backup or restore contains the whole company's data, not just their own jobs. Personal mode is unchanged.

| Tool | What It Does | Mode |
|---|---|---|
| `export_to_excel` | One-way, lossy-by-design snapshot: a workbook with one sheet per table, built from whatever's in the database right now. Edits made to the exported file are never read back. | Personal + Server (not field crew) |
| `export_to_csv` | Same idea as `export_to_excel`, as one `.csv` per table; scope with `tables=[...]` for just a couple of tables. | Personal + Server (not field crew) |
| `export_to_quickbooks_csv` | Customers/Invoices CSVs pre-labeled with QuickBooks Online's own field names — QBO's own "map your fields" import screen still appears, but the mapping is fast since the column names already match. | Personal + Server (not field crew) |
| `backup_job_database` | Lossless, round-trippable full-database backup via SQLite's own online Backup API — safe to run while the database is being actively written to. Defaults to `backup/AI-Prowler-Backup-<timestamp>.db` next to the live database. | Personal + Server (not field crew) |
| `restore_job_database` | Replaces the live database with a backup file — meant for **moving to a new PC**. Requires `confirm=True`; an unconfirmed call changes nothing and shows how many jobs, customers, invoices, quotes, time entries and route stops are live now and how many are in the backup. Always validates the incoming file and takes a safety backup of whatever's live before overwriting it. **Server mode:** if the live database already has records, a confirmed restore is still refused unless `replace_existing=True` is also passed — Claude, Muse, or Grok should only do that after you have seen both counts and said plainly that you want the current data wiped. | Personal + Server (not field crew) |

---

#### AI Agents, Bookings & Calendar Sync (v9.6.1)

The four AI agents (Service Desk, Booking & scheduling, Jobs with its Route flow, HR) — how they work, what they may never do, and every setting: **§28 AI Agents.** Turn these tools on with the **Service Desk** group in Settings → 🧩 MCP Tool Configuration (the Jobs agent's tool is in **Job Tracker & Routing**, the HR agent's in **HR apps**).

| Tool | What It Does | Mode |
|---|---|---|
| `desk_agent_review` | `list` / `practice` / `approve` / `edit` (edits = JSON like `{"body": "…"}`) / `reject` / `up` / `down`, optionally filtered by `kind` (ticket, booking, job, route). Owner or manager; approves only after a clear yes. | Personal + Server |
| `desk_agent_status` | On/off for tickets, bookings and jobs, the runner, how many items wait in the queue and for a person. Owner or manager. | Personal + Server |
| `desk_agent_run_now` | Starts the self-running agent now (Claude API key, Claude subscription on personal installs, or the Grok bot) and the Jobs agent if it's on; retries failed items. Owner. | Personal + Server |
| `jobs_agent` | The Jobs agent: `status`, `list`, `practice`, `approve` / `edit` / `reject` / `up` / `down` (ids like `J12`), `run_now`, `settings` (with both diagrams), `set` (owner; personal installs — on a server at the server PC), `flow`. Returns JSON. Owner or manager. | Personal + Server |
| `hr_agent` | The HR agent from a chat — **counts only**: `status` (on/off, runner, how many waiting) and `run_now`. Its suggestions are reviewed in HR Admin → 🤖 Agent; no HR details are returned. Owner. | Server only (with HR apps on) |
| `review_booking` | Website bookings waiting in 📅 To approve: `list`, `windows`, `approve`, `suggest` (another window), `decline`. Owner; managers on a server when allowed. | Personal + Server |
| `calendar_sync_busy` | Calendar sync step 1: the busy times Claude, Muse or Grok read from the one business Google Calendar (no titles). Owner. | Personal only |
| `calendar_pending_events` | Step 2: confirmed bookings to add, change or delete on that calendar. Owner. | Personal only |
| `calendar_mark_synced` | Step 3: the Google event ids (or errors) for what was written. Owner. | Personal only |
| `calendar_sync_status` | Last sync, stale warning, waiting items, errors, clashes and the sync prompt. | Personal only |

#### CRM tools (December 2026)

The CRM's 56 tools, all in the **CRM (customers, sales, marketing)** group of Settings → 🧩 MCP Tool Configuration, in both modes. On a server only owner, manager and staff accounts may use them; the ones marked *(owner/manager)* refuse staff. How the CRM works: **§30 CRM.**

| Area | Tools |
|---|---|
| Customers | `crm_list_customers`, `crm_get_customer`, `crm_update_customer_profile` (status, tags, preferred contact, notes), `crm_add_contact` (another person at a customer), `crm_add_interaction` (log a call, text, visit), `crm_get_customer_timeline` |
| Today, requests & follow-ups | `crm_today`, `crm_create_service_request`, `crm_update_service_request`, `crm_list_service_requests`, `crm_schedule_followup`, `crm_update_followup`, `crm_set_response_targets` |
| Messages | `crm_sync_messages` (texts, emails, calls and tickets onto timelines), `crm_unmatched_inbox`, `crm_resolve_unmatched`, `crm_draft_message` (opt-outs respected; nothing is sent), `crm_satisfaction_check` ("How did we do? 1 to 5"), `crm_message_templates` |
| Insights & reports | `crm_needs_attention` (At risk / Watch with the reason), `crm_winback_list`, `crm_followup_rules`, `crm_report`, `crm_health_settings` |
| Sales | `crm_sales_today`, `crm_add_lead`, `crm_leads`, `crm_update_lead` (incl. turn into a customer), `crm_add_deal`, `crm_deals` (pipeline), `crm_update_deal`, `crm_sales_settings`, `crm_sales_report` |
| Marketing | `crm_marketing_lists`, `crm_campaign` *(owner/manager)*, `crm_campaign_drafts`, `crm_review_requests`, `crm_referral`, `crm_marketing_plan` *(owner/manager)*, `crm_plan_step` *(owner/manager)*, `crm_marketing_today`, `crm_marketing_results`, `crm_seasonal_reminders` *(owner/manager)* |
| Software sales | `crm_software_account` (trials and renewals), `crm_trial_signups` |
| Licenses & permits | `crm_credentials` *(owner/manager)* (licenses, insurance, bonds, expiry reminders — adding, changing or retiring one re-checks the bids), `crm_license_rules` *(owner/manager)*, `crm_compliance_check` (may we do this work at this address? permit needed?), `crm_compliance_agents` *(owner/manager)* |
| Lead sources | `crm_lead_sources` *(owner/manager)*, `crm_lead_replied` (the reply timer) |
| Public bids | `crm_bid_settings` *(owner/manager)* (work area, trades, schedule), `crm_bid_sources` *(owner/manager)* (bid sites), `crm_bid_scout_run` *(owner/manager)*, `crm_bids`, `crm_bid_pursue` *(owner/manager)* (Go after it — starts the Estimator bid package) |
| CRM agent | `crm_agent` *(owner/manager)* — the AI agent: answers new leads, rates them, follows up, asks for reviews, sums up lead sources; list / approve / reject its suggestions, settings |

The CRM phone app uses one more entry point, `crm_app`, which is never offered to Claude, Muse or Grok. The CRM app reaches it through its own address, `/crm-api` (with `/crm-login` and `/crm-logout`), which accepts nothing else.




### 6.5 Email Tool Setup

#### How to Configure Email (Personal Installs)

On a personal install, email is configured by telling Claude, Muse, or Grok your credentials in a conversation. Claude, Muse, or Grok calls `configure_email` once and your credentials are saved to `smtp_config.json`. You never need to call the tool manually.

Example — just tell Claude, Muse, or Grok:
> *"Configure email with my Gmail address yourname@gmail.com and app password xxxx xxxx xxxx xxxx"*

Claude, Muse, or Grok handles the rest — it detects your provider from the email domain and sets the correct SMTP host and port automatically.

> **Important:** Use an **App Password**, not your regular email password. Most providers block SMTP login with your main password for security reasons.

**Getting an App Password — By Provider**

**Gmail**
Requirements: Google account with 2-Step Verification enabled.
Direct link: https://myaccount.google.com/apppasswords
Steps: Go to the link → Select app: Mail, device: Windows Computer → Click Generate → Copy the 16-character password immediately (shown once only).
SMTP: Host: `smtp.gmail.com` · Port: `587` · Security: STARTTLS

**Outlook / Microsoft 365 (Personal Account)**
Direct link: https://account.microsoft.com/security
Steps: Sign in → Advanced security options → App passwords → Create a new app password → Copy immediately.
SMTP: Host: `smtp.office365.com` · Port: `587` · Security: STARTTLS

**Microsoft 365 Work / School Account**
Your IT administrator must have SMTP AUTH enabled for your account. Ask IT to enable it, then use your regular M365 password (or IT-issued app password).
SMTP: Host: `smtp.office365.com` · Port: `587` · Security: STARTTLS

**Yahoo Mail**
Direct link: https://login.yahoo.com/account/security
Steps: Sign in → Generate app password → Select Other App → Name it → Click Generate → Copy the password.
SMTP: Host: `smtp.mail.yahoo.com` · Port: `587` · Security: STARTTLS

**Apple iCloud Mail**
Direct link: https://appleid.apple.com
Steps: Sign in → Sign-In and Security → App-Specific Passwords → click + → Name it → Create → Copy the generated password (format: `xxxx-xxxx-xxxx-xxxx`).
SMTP: Host: `smtp.mail.me.com` · Port: `587` · Security: STARTTLS

#### How to Configure Email in Server Mode

In server mode, `configure_email` is suppressed. Email is configured directly in the GUI:

1. Connect to the server via Remote Desktop
2. Open AI-Prowler → **Settings → 📧 Email Configuration**
3. Enter your SMTP credentials (same app password process as above)
4. Click **💾 Save Config**
5. Click **📧 Test Connection** to verify

This server-wide email config is used for: token recovery, Send Token Email (Admin tab), and all `send_email` / `send_alert` calls from field crew.

#### Who the Recipient Sees When field_crew Sends Email

When a field crew member uses `send_email` or `send_alert`, the email sends via the server's configured SMTP account but AI-Prowler personalises it using the employee's registered name and email:

| Header | Value | Where it comes from |
|---|---|---|
| From (display name) | Employee Name via Company | Employee name + server from_name |
| From (address) | server@company.com | Server SMTP address (required for sending) |
| Reply-To | employee@personal.com | Employee's email from their user record |

When the customer clicks Reply, the reply goes directly to the employee's personal email — not to the generic company inbox. The employee receives the customer reply on their phone like any normal email.

---

## 7. Remote Access — Claude.ai on Mobile and Web

The Remote Access feature lets you use AI-Prowler with Claude.ai from any device — your phone, tablet, or any web browser — using the same agentic RAG capability as Claude Desktop.

### Personal Mode Setup (Fully Automated)

1. **Set a Bearer Token** — In Settings → Remote Access, enter any string as your Bearer token — this is the password Claude uses to connect to your knowledge base. Make it something strong (e.g. `MySecret123!`). Click **Save Token**.
2. **Start the HTTP Server** — Click **▶ Start HTTP Server**. The status light turns green.
3. **Subscribe** — Click **🛒 Subscribe — Personal**. Complete Stripe checkout. Check your email for an activation code (format: `APRO-XXXXXX-XXXXXX-XXXXXX`).
4. **Configure** — Paste the activation code into the **Activation Code** field in Settings → Remote Access. Click **⚡ Configure Mobile Access**. AI-Prowler automatically:
- Fetches your tunnel credentials from the activation server
- Creates a Cloudflare tunnel with a permanent public URL
- Installs `cloudflared` as a Windows service
- Starts the tunnel (shown as **Tunnel active (Windows service)**)
- Auto-fills your license key, domain, and tunnel token fields
5. **Connect Claude.ai** — Click the red **📖 Connect Claude.ai (auto)** button. A popup explains the steps and copies your MCP URL to the clipboard. Click OK — Claude.ai opens to the Add Custom Connector dialog. Paste the URL, name it **AI-Prowler Local**, leave OAuth fields blank, click Add. Enter your Bearer token when prompted. Set **Always Allow** for all tools.

> **No Cloudflare account needed.** The subscription automatically provisions and manages your Cloudflare tunnel. No manual DNS, no dashboard setup, no domain purchase required.

### Business Server Mode Setup (Fully Automated)

See **Section 9** for the full server deployment guide. In brief:

1. **Start the HTTP Server** in Settings → Remote Access
2. **Subscribe** — Click **🛒 Subscribe — Business** in the Business Subscription & Server Setup panel. Complete Stripe checkout.
3. You will receive **N+1 emails**:
- One **server activation email** (subject: *AI-Prowler Business Server — Your Activation Code*) — for configuring the server machine
- One **personal seat email per employee** (subject: *AI-Prowler Personal — Seat N of M — Forward to your employee*) — forward each to the right team member
4. **Auto-Configure** — Paste your server activation code and click **⚡ Auto-Configure Server**. The tunnel is provisioned and the server is live.
5. **Test** — Click **🌐 Test Server Connection** — the LED turns green when the server is publicly reachable.
6. **Share the Connector URL** — Copy the URL from the Server Connection Test panel and add it as a custom connector in Claude.ai (Team plan: once via Org Settings; Pro plan: each employee individually).

### Status Lights

- **Internet ●** — green when your PC can reach the internet
- **Subscription ●** — green = active; yellow = expiring/grace; red = blocked

### Keep It Running Panel

The **Keep It Running** panel ensures Windows doesn't interrupt your MCP server.

- **LED power status indicators** — green = correctly configured, red = needs attention
- **⚡ Apply Power Settings Now** — sets sleep to Never, disables hibernate, sets Windows Update Active Hours
- **📋 Power Settings Guide** — full manual instructions

### Connecting Claude.ai — Personal Mode Step by Step

1. Click the **📖 Connect Claude.ai (auto)** button in Settings → Remote Access
2. Read the popup instructions — your MCP URL is already copied to clipboard
3. Click OK — Claude.ai opens to the Add Custom Connector form
4. Paste URL into **Remote MCP server URL** field
5. Name it **AI-Prowler Local** — this exact name matters: if you ever also connect to a company **AI-Prowler Server**, distinct names let Claude, Muse, or Grok tell the two knowledge bases apart instead of guessing which one you mean
6. Leave **OAuth Client ID** and **OAuth Client Secret** blank
7. Click **Add** — Claude.ai connects to your tunnel and prompts for auth
8. Enter your Bearer token
9. Set **Always Allow** for all tools in the connector panel

---

> **Remote PWA app (personal mode only — not available in Server mode):** the same tunnel also serves a standalone browsable dashboard app at `/remote/` — separate from the MCP connection above. Full setup and tab-by-tab reference: **Section 26 — Remote PWA App**.

---

### File Transfer Tools (Personal Mode Only)

Two MCP tools let Claude, Muse, or Grok read and write files directly via the Remote Control PWA's existing HTTP endpoints, with no base64 encoding and no context-window overhead. Both tools are **personal mode only** — they are invisible in the MCP tool list on server-mode installs (Tier A suppressed) and return a ⛔ error if somehow called on a server install. The underlying HTTP endpoints enforce the same gate independently.

#### Prerequisites

- Remote Access must be configured (Cloudflare Tunnel active, bearer token set)
- The file must be inside a **tracked directory** (use `index_path()` if not already tracked)
- For uploads: the destination directory must be in the **writable allowlist** — call `grant_write_access(directory)` first if it's a new destination

#### `get_file_download_url(file_path)` — Reading files without base64

Returns a signed HTTPS URL that Claude, Muse, or Grok passes straight to `web_fetch()` to read any tracked file directly into the conversation.

**The workflow:**
```
You: "Read the contents of C:\Users\david\Documents\Misc\notes.md"
Claude, Muse, or Grok: [calls get_file_download_url("C:\Users\david\Documents\Misc\notes.md")]
Claude: [tool returns {"download_url": "https://your-tunnel.../remote/download?path=...&token=..."}]
Claude, Muse, or Grok: [calls web_fetch(download_url)]
Claude, Muse, or Grok: [file content arrives inline — readable in the conversation]
```

**What the endpoint enforces:**
- Bearer-token auth (embedded in the URL query string)
- File must be inside a tracked readable directory
- Extension allowlist: `.pdf`, `.docx`, `.xlsx`, `.doc`, `.xls`, `.pptx`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.webp`, `.heic`, `.mp4`, `.mov`, `.avi`, `.txt`, `.md`, `.csv`, `.json`, `.log`, `.py`, `.js`, `.html`, `.css`
- 50 MB size limit
- 20 downloads per bearer-token per hour (rate limit)

**Text files** (`.txt`, `.md`, `.csv`, `.py`, `.js`, `.html`, `.json`, `.log`) arrive fully readable inline in the conversation. **Binary files** (`.pdf`, `.docx`, `.xlsx`, images, video) arrive as describable content Claude, Muse, or Grok can summarise or comment on.

**Common errors:**
- `❌ File not found` — check the path is correct and the file exists on disk
- `❌ not in the download allowlist` — file type not supported; convert or use a supported extension
- `❌ not inside a tracked directory` — call `index_path(directory)` to track the parent folder first
- `❌ exceeds the 50 MB download limit` — split or compress the file
- `❌ No tunnel_domain configured` — set up Remote Access (Cloudflare Tunnel) in Settings first
- `❌ No remote_token configured` — set a Bearer Token in Settings → Remote Access first

#### `get_file_upload_url(filename, target_directory)` — Uploading files without base64

Returns a signed HTTPS URL and `multipart/form-data` field instructions so Claude, Muse, or Grok can upload a file to any writable tracked directory. The file is saved and automatically re-indexed into ChromaDB so it immediately becomes searchable.

**Workflow — Claude, Muse, or Grok uploads a file it generated (via `run_script`):**
```
You: "Save this report to C:\Users\david\Documents\Misc\report.md"
Claude, Muse, or Grok: [calls get_file_upload_url("report.md", "C:\Users\david\Documents\Misc")]
Claude, Muse, or Grok: [tool returns {"upload_url": "...", "curl_example": "curl -X POST ..."}]
Claude, Muse, or Grok: [creates the file locally, then calls run_script(curl_example)]
```

**Workflow — Browser artifact upload:**
```
Claude, Muse, or Grok: [calls get_file_upload_url("data.csv", target_dir)]
Claude, Muse, or Grok: [builds a React/HTML artifact with the returned upload_url and field names]
You: [drag-drop your file into the artifact — it POSTs directly to AI-Prowler]
```

**What the endpoint enforces:**
- Bearer-token auth (token in the `token` form field)
- Directory must be in the writable allowlist
- File is saved as `target_directory\filename` and the directory is re-indexed immediately
- Any existing file with the same name is overwritten

**Multipart fields (for custom artifact/curl use):**
| Field | Value |
|---|---|
| `file` | The file bytes, with the correct filename |
| `dir` | Absolute Windows path to the target directory |
| `token` | Your bearer token (from `config.json → remote_token`) |

**Common errors:**
- `❌ not in the writable allowlist` — call `grant_write_access(target_directory)` first, then retry
- `❌ not inside a tracked directory` — call `index_path(directory)` to track the folder, then `grant_write_access()` to make it writable, then retry
- `❌ filename must not be empty` — provide a non-empty filename
- `❌ No tunnel_domain configured` — set up Remote Access first

---

## 8. Mobile Subscription Management

### Subscription Plans

| Plan | Price | Users | Use Case |
|---|---|---|---|
| Personal | $10/month | 1 | Single user, one Windows PC + Claude.ai mobile |
| Business | $10/month per seat | Up to 50 seats | Team — each seat comes with a **personal AI-Prowler** and the company's **AI-Prowler Server** |

**What a Business seat includes:** a personal AI-Prowler for that person's own PC, with its own files, activation code and phone access, **and** use of the company's shared AI-Prowler Server, in the role the owner gives them. The whole company shares one server.

**One AI key for the crew:** crew members don't each need a Claude Pro account. They ask Lexi, who answers through one company API key (Claude, Grok or Muse) that the owner saves on the server. The AI company bills the business for what the team uses; the owner can set a monthly budget and a limit per person. See **On an AI-Prowler Server** in the Lexi chapter.

### Personal Plan — How to Subscribe

Click **🛒 Subscribe — Personal** in Settings → Remote Access → Mobile Access Subscription. Complete Stripe checkout. You will receive one activation email with your code within minutes. Paste the code and click **⚡ Configure Mobile Access**.

### Business Plan — How to Subscribe and What You Receive

Click **🛒 Subscribe — Business** in Settings → Remote Access → Business Subscription & Server Setup. Complete Stripe checkout.

You will receive **N+1 emails** (where N = your seat count):

| Email | Subject | For whom | What to do |
|---|---|---|---|
| 1 (server) | *AI-Prowler Business Server — Your Activation Code* | You (the owner) | Paste code into server machine, click Auto-Configure Server |
| 2…N+1 (per seat) | *AI-Prowler Personal — Seat N of M — Forward to your employee* | Each employee | Forward as-is — employees use these to set up their own PC |

**What each employee receives** (their personal seat email):
- Their own `APRO-XXXXXX-XXXXXX-XXXXXX` personal activation code
- Their own Cloudflare tunnel (unique public URL for their PC)
- Instructions to install AI-Prowler Personal and click **⚡ Configure Mobile Access**
- The company server connector URL so they can also connect to the shared company knowledge base

**What Claude plan employees need:**
A free Claude account can have one custom connector. An employee who connects to both their own AI-Prowler and the company server needs **Claude Pro** (individual) or a seat on the company's **Claude Team** plan. Crew who use Lexi and the apps instead of Claude chat don't need a Claude account.

| Option | Connector setup |
|---|---|
| **Claude Pro** (per person) | Each employee adds the connector individually: Settings → Connectors → + → Add custom connector — name it **AI-Prowler Server** |
| **Claude Team** (org plan) | Owner adds once via Organization Settings → Connectors (name it **AI-Prowler Server**); employees just click Connect |

👉 Upgrade at: https://claude.ai/upgrade

### Activation

**Personal:** Paste your `APRO-XXXXXX-XXXXXX-XXXXXX` code into the Activation Code field in Settings → Remote Access and click **⚡ Configure Mobile Access**. The entire tunnel setup is automated.

**Business server:** Paste your server code into the Activation Code field in Settings → Remote Access → Business Subscription & Server Setup and click **⚡ Auto-Configure Server**. Then click **🌐 Test Server Connection** to confirm the server is publicly reachable.

### Grace Period

If your subscription lapses, a 30-day grace period begins. After 30 days, access is suspended until renewal.

### Mobile Activation — Machine Management (Personal Mode Only)

Your personal AI-Prowler subscription activates on 1 machine at a time. The Mobile Activation section in Settings shows your current activation status and provides tools for machine management.

| Button | Purpose |
|---|---|
| **Check Activation** | Checks whether this machine is the active install. Shows activation status from the cloud registry. |
| **Transfer to This Machine** | Moves your subscription to this machine. Use when replacing your computer. Atomically releases the old machine and activates the new one. |

**How to replace your computer:**
1. On the new machine, install AI-Prowler and enter your Bearer token in Settings → Remote Access.
2. Click **Check Activation** — shows the old machine is currently active.
3. Click **Transfer to This Machine** — a confirmation dialog shows the previous and new machine IDs.
4. Confirm — the old machine is released and this machine is activated in one step.

> **Note:** The Mobile Activation panel does not appear in Business server mode. Server installs are not machine-limited.

### Token Recovery (Business Server Mode Only)

Token recovery is available in Business server mode for admins who forget their bearer token. It is **not available in personal mode** — in personal mode you simply type a new token in Settings → Remote Access → Bearer Token and click Save Token.

In server mode, if you forget your token:

1. Click **Admin** tab — the login dialog appears
2. Click **"Forgot your token? Send recovery email"**
3. Select your name from the dropdown
4. Click **Send My Token by Email** — your existing bearer token is emailed to your registered address
5. Check your email and use the token to log in

If email is not configured or you have no email on record, click **Manual Recovery** — this shows the path to `users.json` where bearer tokens are stored as the top-level keys alongside your name.

> **Note:** There are no temporary tokens or expiry timers. Your actual permanent token is emailed to you directly.

---

## 9. Business Server Mode — Multi-User Access

Business edition lets you run AI-Prowler in server mode on a company machine so a whole team reaches one shared knowledge base from Claude, Muse, or Grok on their phones and laptops.

### The Big Picture

A Business subscription provisions three things automatically when you subscribe:

1. **One server tunnel** — a dedicated Cloudflare Tunnel for the company server machine. The owner activates it with the server activation code and clicks **⚡ Auto-Configure Server**.

2. **N child seat keys** (`AP-CHLD-...`) — one per seat, for authenticating each employee's mobile access to the company server. Assigned in the Admin tab.

3. **N personal licenses** (`AP-PERS-...`) — one per seat, each with its own Cloudflare Tunnel and activation code. These are emailed to the owner (one email per seat) to forward to each employee. Employees install AI-Prowler Personal on their own Windows PC and use these exactly like a standalone personal subscriber — completely separate from the company server.

**In summary: every business seat includes both mobile server access AND a personal PC license.**

### Server Deployment — Step by Step

1. Install AI-Prowler Server on the company Windows PC
2. Go to **Settings → Remote Access**
3. Start the HTTP Server (**▶ Start HTTP Server**)
4. Click **🛒 Subscribe — Business** — complete Stripe checkout
5. Check your email for the server activation code (subject: *AI-Prowler Business Server — Your Activation Code*)
6. Paste the code into the **Activation Code** field and click **⚡ Auto-Configure Server**
- Tunnel is provisioned, cloudflared service installed, license key auto-filled
7. Click **🌐 Test Server Connection** — LED turns green when publicly reachable
8. Go to the **Admin** tab and add your employees as users
9. Forward each per-seat personal email to the right employee

> **Employees who add more than one custom connector need a Claude Pro or Claude Team plan**; a free account can have one. See Section 8 for plan comparison and connector setup instructions.

### Employee Setup — What Each Employee Does

Each employee receives a forwarded email containing:
- Their personal `APRO-XXXXXX-XXXXXX-XXXXXX` activation code
- Step-by-step instructions to install AI-Prowler Personal
- The company server connector URL

Employee steps:
1. Download and install **AI-Prowler Personal** from the website
2. Go to Settings → Remote Access → paste their personal activation code
3. Click **⚡ Configure Mobile Access** — their own tunnel goes live
4. Click the red **📖 Connect Claude.ai (auto)** button — adds their personal connector; name it **AI-Prowler Local**
5. Add the company server connector URL separately in Claude.ai → Settings → Connectors → + → Add custom connector, naming it **AI-Prowler Server**

They now have **two connectors** in Claude.ai: **AI-Prowler Local** (their own private documents) and **AI-Prowler Server** (the shared company knowledge base). Using these exact, distinct names — rather than naming both just "AI-Prowler" — lets Claude, Muse, or Grok tell the two apart and route requests to the right one instead of guessing.

### Edition and Mode

Two runtime settings in `config.json` decide how an install behaves:

| Setting | Values | Meaning |
|---|---|---|
| `edition` | `home` / `personal` / `business` | License tier |
| `mode` | `personal` / `server` | Deployment mode |

The Admin tab appears only when `edition = business` AND `mode = server`.

> **Note:** Configuring server or personal mode should be done after install and before indexing. After that it should not be changed — the two database formats are not compatible.

### Roles

| Role | Description | Manages Users |
|---|---|---|
| owner | The company account holder. One per company. | ✅ Always |
| manager | Senior user. Can be granted delegated admin rights. | ✅ If granted |
| staff | Regular employee — also the crew-lead tier: sees and edits every crew's jobs in the Jobs App. | ❌ |
| field_crew | Field employee — sees and edits only the jobs assigned to them in the Jobs App. | ❌ |

**For the knowledge base, role gates only two things:** Admin tab access (owner, and manager if granted "Can manage users") and part of `untrack_directory` (see §6.3 — own personal directory is open to every role; owner or delegated admin is required only outside it). It does **not** gate what a user can search, whether they can index, or whether they can list tracked paths (`list_tracked_directories` is scope-gated, same visibility as search) — those are controlled entirely by scopes, below.

**For job data (the job tracker and the Jobs App), role does matter** — it decides which jobs a user sees and edits, which Database tables they can open, and whether they get the Reports screen. Scopes play no part there. See **Roles and Scopes in the Jobs App** below and **Section 25**.

The role labels are also useful for the Admin tab's own bookkeeping — a quick visual read of who's who in the Active Users table.

### Scopes — Controlling What Each User Can See

Scopes are the data-access groups you define to match how your business is organized. Under the hood, every install uses **one shared knowledge base** — there's no separate database "collection" per scope. Each indexed chunk carries a scope tag (`sales`, `office`, `shared`, `private:<user>`, etc.), and search results are filtered by that tag at query time. A scope is purely a label you assign, not infrastructure you have to keep in sync.

**Every user's search visibility follows the exact same formula, with no exceptions for role — including the owner:**

- `shared` (always included — the company-wide default)
- their own assigned scopes
- their own private scope, if **Private collection enabled** is ticked for them

There is no "see everything" role. If the owner needs to see a scope, it has to be assigned to them like anyone else. This also means indexing content doesn't leak it to anyone new — indexing was never the confidentiality boundary; scope + search is the *only* boundary.

**Managing the scope catalog:** scopes are picked from an admin-managed list, not free-typed. In the Admin tab, click **🏷️ Manage Scopes** to add or remove entries (up to 15). `shared` is always available and isn't listed — it can't be removed. Private scopes are per-user and also aren't listed here — they're controlled by the **Private collection enabled** checkbox on each user, not the catalog. Removing a scope from the catalog only stops it being offered for *new* assignments — it does not retroactively unassign it from anyone who already has it, or unscope any file already tagged with it.

**Scope example — a window and pressure washing company:**

| Employee | Scopes assigned | Private enabled | What they can search |
|---|---|---|---|
| David (owner) | `office`, `sales` | ✅ | office docs, sales docs, shared, own private |
| Maria (office manager) | `office` | ❌ | office docs, shared |
| Jake (field crew) | `field` | ✅ | job sheets/manuals, shared, own private |

Note David (the owner) only sees `office`/`sales`/shared/his own private here — not Maria's or Jake's content — because there's no more owner-sees-everything exception. If David needs visibility into a scope he doesn't have, he assigns it to himself the same way he'd assign it to anyone else.

### Roles and Scopes in the Jobs App

Every server-mode user can open the Jobs App (Section 25) at `/jobs/` on the server's tunnel URL and log in with their **name and personal token** from the Admin tab. What they see there depends on their **role**, not their scopes:

| In the Jobs App… | owner | manager | staff | field_crew |
|---|---|---|---|---|
| Jobs, Board, Calendar, Route — whose jobs | every crew | every crew | every crew | only jobs whose **Crew / Technician** is their name (a blank crew means *unassigned*, not *everyone*) |
| Edit, reschedule, delete a job | any job | any job | any job | their own jobs only |
| Route for another crew (build, reorder, approve, 📧 email) | ✅ | ✅ | ✅ | their own route; 📧 Email Route always goes to themselves |
| Clock in / out | ✅ | ✅ | ✅ | ✅ on their own jobs |
| Photos | any job | any job | any job | their own jobs |
| Database tab — Jobs_Schedule, Customers, TimeLog, Route_Planner | ✅ | ✅ | ✅ | ✅ (job rows filtered to their own; Customers readable for gate codes and access notes; pricing/status fields on Customers are locked) |
| Database tab — Settings, Services_Pricing, Quotes, Invoices | ✅ | ✅ | ✅ | ❌ not shown, and refused by the server |
| Reports screen (revenue, hours, stale customers, reminders) | ✅ | ❌ | ❌ | ❌ |
| Messages (SMS/WhatsApp) | ✅ | ✅ | ✅ | ✅ |

- **Scopes don't apply to job data.** Scopes decide which *indexed documents* a user can search. The job tracker is one database; the role decides how much of it a user sees. A field crew member with no scopes at all still sees their own jobs.
- **One job database for everyone.** Every user works in the same shared job database; only their role decides which rows they see (see Section 10 → *Server Mode: One Shared Job Database*).
- **Tools hidden on the server.** Tools that act on the server machine itself (running scripts, file tools, the SMS inbox — see §6.2 Tier A) are not available to anyone in server mode, including the owner, and so never appear in the Jobs App.
- **Rules are enforced on the server.** Hiding a tab in the app is only a convenience; the server refuses the same actions if they are tried another way.
- **Changing a role** takes effect the next time the user logs in to the Jobs App.

### The Admin Tab (Server Mode Only)

The Admin tab appears only when `edition = business` AND `mode = server`. Authentication required — enter your bearer token to unlock.

**Seat Summary Strip** — shows total seats, assigned seats, and available seats at the top of the Admin tab.

**Active Users Table**

| Column | Description |
|---|---|
| Name | Employee's display name |
| Email | Optional contact email (used for Reply-To on outbound emails) |
| Cell Phone | Optional cell number for SMS |
| Cell Carrier | Carrier for email-to-SMS gateway (if applicable) |
| Role | owner / manager / staff / field_crew — see §9's note on what role does and doesn't gate |
| Scopes | The data-access scopes assigned to this user, from the catalog |
| Manages Users | ✓ if this user has delegated admin rights |
| Private Coll. | ✓ if a private knowledge-base scope is enabled for this user |
| Home Addr. | ✓ if a home address is saved for this user (used when their route starts/ends at home) — the address itself is never shown in the table |
| Seat (key) | The masked child license key assigned to this user |
| Status | active or suspended |
| Token | ●●●●●●●● (always masked — use Regenerate Token to issue a new one) |

**Action Buttons**

| Button | Action |
|---|---|
| ➕ Add User | Opens the Add User dialog |
| ✏️ Edit | Opens the Edit dialog for the selected user |
| 🔑 Regenerate Token | Issues a new random bearer token — old token stops working immediately |
| 🚫 Suspend/Activate | Toggles active/suspended without deleting the user |
| 🗑 Remove | Permanently deletes the user and frees their seat |
| 🏷️ Manage Scopes | Add or remove entries in the shared scope catalog (up to 15) — see the Scopes section above |
| ↻ Refresh | Reloads users.json and repaints the table |

> **No AI passwords to manage (2026-10-22).** AI routing in the Jobs app is done with each person's own AI chat (📋 Copy AI Route / 🗓️ Plan Week — Section 25), so there is nothing to set up for it here. The old **🤖 AI Route Token** button, **AI Route** column and **🧠 AI Route runner** panel (Claude Code CLI install, on-demand runner, per-user Claude tokens) were removed; tokens saved by an older version are deleted automatically.

**Adding a User (Step by Step)**
1. Click ➕ Add User
2. Fill in Name (required), Email (optional), Cell Phone (optional), Cell Carrier (optional)
3. Choose a Role
4. **Select Scopes** — a multi-select list (Ctrl/Shift-click for multiple) populated from the scope catalog. Manage the catalog itself via 🏷️ Manage Scopes if the scope you need isn't listed yet.
5. Optionally tick **Can manage users** (managers only) and **Private collection enabled**
6. Assign a **License seat** from the dropdown (unassigned child keys)
7. Bearer token — leave blank to auto-generate (recommended)
8. Click Save

**Giving Each Employee Access**
Once added, hand them:
1. Their bearer token — send securely (or use Regenerate Token in the Admin tab)
2. The company's Claude.ai connector URL — shown in Settings → Remote Access → **Server Connection Test** panel. Copy it with the **📋 Copy** button.

The employee adds that connector in Claude.ai settings, authenticates with their bearer token, and starts a new conversation. Their personal AI-Prowler (from their seat email) connects them to their private documents. The server connector connects them to the shared company knowledge base. Both connectors can be active simultaneously in Claude.ai.

### Assigning Scopes to Folders — Update Index Tab

Beyond assigning scopes to *users*, an owner/manager also assigns a scope to each tracked *folder or file*, from the Update Index tab:

1. Select a tracked folder or file in the list.
2. Click **🔀 Change Scope for Selected**.
3. Pick a scope from the dropdown (same catalog as the Admin tab) and click **Stage Change**.

The change is **staged, not immediate** — the tracked-items list shows `→<scope> (pending)` for that row until you actually run **Update Selected** or **Update All**. Running either commits the staged scope and re-indexes the path in the same step, so every chunk comes out freshly tagged with the new scope. Nothing is written to disk from the staging step alone; if you stage a change and never run an update, it simply never takes effect.

A folder with no scope assigned at all defaults to `shared` once it's tracked and indexed — never blocked, never silently guessed into something more restrictive.

### Replacing the Server Machine

1. Install AI-Prowler Server on the new machine
2. Go to Settings → Remote Access → Business Subscription & Server Setup
3. Paste your original server activation code and click **⚡ Auto-Configure Server** — the same tunnel token is returned (re-claims are allowed from a new machine)
4. Copy `users.json`, `license_seats.json`, and the whole `AI-Prowler` folder in your user folder (it holds the search index: `rag_database` or `rag_database_v2`, and `rag_index.json`) from the old machine (if recoverable) — or re-enter users manually via the Admin tab
5. All employees' Claude.ai connectors continue to work — the URL doesn't change

> **Why no transfer step is needed:** The server license key has no machine lock. It is validated against your subscription record for validity and seat count only. You can run it on any machine.

---

## 10. Small Business Service Tools & Job Tracker Workflow

The Small Business tab provides configuration and quick-reference for the field service automation MCP tools. These tools let Claude, Muse, or Grok act as your field service assistant from a conversation.

> **The job tracker's canonical live data store is a SQLite database (`ai_prowler_jobs.db`) — see Job Tracker Database (SQLite) below.** This section also covers two purpose-built features: the **Job Board** (a live admin kanban view) and **Data Portability** (export/backup/restore tools).

### Free Tools

Five tools require no setup and work immediately: `get_weather` (Open-Meteo + Nominatim), `geocode_address` (Nominatim / OpenStreetMap), `optimize_route` (OSRM public routing server), `build_maps_url` (Google Maps / Apple Maps URL scheme), and `build_daily_route` (Nominatim + OSRM, same as `optimize_route` — see below). None need an API key.

> **Saves as you go (2026-12).** The Small Business tab saves each change the moment you make it; where a Save button used to be you'll see **✓ Saves as you go**. Save buttons remain only for keys, tokens and payment settings, so a half-typed key is never saved. A setting AI-Prowler refuses still shows its warning.

> These tools are documented, along with every other Small Business tool, an end-to-end daily workflow, and example prompts, in the **🔧 View All Service Tools & Example Prompts** popup opened from the Small Business tab — they no longer have a dedicated always-visible panel there.

### Complete Contractor / Job Tracker Tool List

Every MCP tool built for the field-service/contractor workflow, in one place. Full detail on `create_customer`, `create_quote`, and `build_daily_route` is in the section immediately below this table; everything else is documented at the point where it's first used in the **Typical Small Business Contractor Workflow** walkthrough further down this section.

**Reading & editing job tracker data** *(the same data shown in the Jobs PWA App's Board, Jobs, and Database tabs)*

| Tool | What it does |
|---|---|
| `read_job_spreadsheet` | Reads rows from any table, with optional date/customer/status filters |
| `update_job_spreadsheet` | Edits an **existing** row's columns by exact header match — status, payment, notes, anything |
| `get_sheet_columns` | Lists a table's exact column headers — useful before an `update_job_spreadsheet` call that needs to match them precisely |
| `check_tools_status` | Reports which Small Business tools are configured/available on this connection |

**Creating new records** *(each appends a brand-new row with an auto-generated ID — never use these to edit an existing row; use `update_job_spreadsheet` for that)*

| Tool | Sheet | Auto-generated ID |
|---|---|---|
| `create_job` | `Jobs_Schedule` | `JOB-####` |
| `create_customer` | `Customers` | `CUST-####` |
| `create_quote` | `Quotes` | `QTE-####` |

**Routing & location** *(all free, no API key needed)*

| Tool | What it does |
|---|---|
| `geocode_address` | Address → latitude/longitude (Nominatim / OpenStreetMap) |
| `get_weather` | Current conditions + forecast (Open-Meteo + Nominatim) |
| `optimize_route` | Solves the optimal visit order + drive times for a list of stops (OSRM) |
| `build_maps_url` | Turns a stop list into a tap-to-navigate Google/Apple Maps link |
| `build_daily_route` | Builds the **whole day's** route from `Jobs_Schedule` in one call — auto-geocodes, flags conflicts, writes `Route_Planner`, emails the link. See below. |
| `get_home_address` | Returns your configured home/shop address (personal mode only) |

**Time tracking**

| Tool | What it does |
|---|---|
| `log_time_entry` | Clocks in or out for a job and calculates elapsed time |

**Mileage tracker (business miles for taxes)**

An IRS-ready mileage log in the Jobs app's **Mileage** tab (Personal and Server mode). Trips build themselves when you clock out of your last job of the day: home (or the company location) → each job → home, using the clock-in/out GPS points, or the job address when GPS is missing. **Settings → Route Origin Mode** decides the commuting rule: *Jobs Only* treats home as your office, so the home legs count as business; *Company Location* counts home ↔ company as commuting, which is not deductible.

- **Any business trip, any time:** tap **▶ Start trip / ■ End trip**, use **＋ Add trip**, type a sentence ("Home Depot for ladders, 12 miles, round trip"), or just tell Claude, Muse, or Grok (by voice or typing) — they log it with `add_mileage_trip` and ask for anything missing, such as the miles or the purpose. A specific business purpose is required — the IRS doesn't accept just "business".
- **Database → 🚗 Miles:** the running log of every trip as a table (newest first), with a date range, search, Show removed, and ＋ Add trip. Tap a row to edit it, remove it, add a stop, or see its change history — the same audited edit as the Mileage tab.
- **Vehicles by VIN:** add every vehicle with its VIN; mark a crew member's own car as crew-owned (its trips are reimbursable, not the business's deduction). Pick today's vehicle on the **Clock** screen. Record the odometer on Jan 1 and Dec 31 for each vehicle's total yearly miles (Form 4562).
- **Changes are kept:** every edit needs a reason and is stored with who and when. Removing a trip marks it removed, it is never deleted. Owners can lock a month once it's reviewed.
- **Phone died / forgot to clock out:** the Mileage tab shows **Needs fix**. Enter the time you left and a reason, and the day rebuilds. Use **Add a stop** to insert a supply run between two jobs.
- **Schedule changes are followed automatically:** when a job is moved, cancelled, deleted, re-addressed, its clock times are fixed, or the route is rebuilt, that day's trips are rebuilt the next time anyone opens the Mileage tab or a report — whichever app or tool made the change. Trips you edited by hand, locked months, and submitted or paid reimbursements are never overwritten. **Recalculate a day** still works any time.
- **Customer cancelled at the door:** tap **🚫 Cancelled on arrival** and pick the job. The drive there still counts as a business trip ("Smiths – cancelled on site") and the job is marked Cancelled.
- **Past days:** owners can **Rebuild past mileage** from existing clock-ins. Preview first; nothing is written until you confirm.
- **Crew reimbursement (crew-owned cars):** paid back at the IRS rate plus parking and tolls, per pay period (Database → Settings → Mileage Reimbursement Period: weekly, biweekly, or monthly). The crew member taps **Submit** on the Mileage tab (not allowed while a day needs a fix); the owner or a manager **Approves** (the amount is then fixed) or **Returns** it with a note; once paid, **Mark paid** with the date, method (check, cash, payroll, transfer) and reference. Submitted and approved trips can't be changed, paid trips are locked, and nobody can approve their own. Every step is kept with who and when. **PDF** gives the reimbursement statement. The last few paid ones stay on the owner's Mileage tab under **Recently paid**, so their statements are still at hand.
- **Reminders** (each can be turned off in Database → Settings → Mileage Reminder - …): gaps to fix (after 7 PM), Monday's weekly review, submit / approve / pay at the end of a pay period, and odometer readings at year end and for vehicles with none. They show at the top of the Mileage tab; the owner also gets them in the 🚗 Mileage Reminders email (Proactive Alerts, 7 PM) and the Morning Briefing.
- **🤖 Review with AI** (Mileage tab and Reports): checks the range for miles far from the approved route, trips that don't match the odometer, unusually long legs, duplicates, job trips on days nobody clocked in, one vehicle with two drivers, vague purposes, trips with no vehicle, commute legs misclassified for Route Origin Mode, late edits, and paid reimbursements changed afterwards. Nothing changes until you tap **Fix**; **Skip** hides a finding for good. On Mondays the Morning Briefing includes a short review of last week. You can also ask Claude, Muse, or Grok: "Review October mileage and fix the obvious problems" — each fix is applied only after you confirm.
- **Export:** **⬇ PDF / Excel / CSV** on the Mileage tab (this view) and Reports (any range). The PDF is the IRS mileage log: summary, deduction by rate period, crew reimbursement status, the Form 4562 per-vehicle sheet, record checks, then every trip. Excel has Trips, Summary, Reimbursement, and Vehicles sheets. Ask Claude to email it to your accountant.
- **Reports → Mileage & deduction:** business and commute miles by driver, vehicle, and month; the deduction at the IRS rate for each period (2026: 72.5¢ Jan–Jun, 76¢ Jul–Dec) plus parking and tolls; crew reimbursement owed, submitted, approved but unpaid, and paid; the per-vehicle Form 4562 sheet; and IRS record checks.
- **Turn it off:** Database → Settings → **Mileage Tracking Enabled** → Disabled (owner/manager). It's on by default. Off is for a business where the vehicle is used 100% for work and the miles are tracked by the odometer at the start and end of the year: the app then never asks anyone about miles. There's no vehicle picker at clock-in, no Start/Add trip, no gaps, reminders or reimbursements, and no new trips are added to the mileage log. Your **route still shows miles driven** exactly as before. The Mileage tab, Reports → Mileage and Database → Miles stay; they just get no new data. Trips already logged are kept.
- **Mileage settings (Database → Settings):** Mileage Tracking Enabled, Mileage Reimbursement Period (weekly / biweekly / monthly), Mileage Pay Period Start (the date weekly and biweekly periods count from), and one Enabled/Disabled row per reminder — Mileage Reminder - Daily Gaps, - Weekly Review, - Pay Period, - Odometer. Changes apply as soon as you save.

| Tool | What it does |
|---|---|
| `get_mileage_log` | Trips, gaps to fix, vehicles, rates, totals, reminders, and reimbursement status for a date range |
| `build_mileage_log` | Rebuilds a day from clock-ins, or backfills a date range (preview first) |
| `add_mileage_trip` | Logs a business trip by form fields, GPS points, or free text / voice |
| `update_mileage_trip` | Edits (with a reason), removes, or splits a trip; shows its change history |
| `fix_mileage_gap` | Fills a missing clock-out (dead phone) and rebuilds the day |
| `manage_vehicles` | Adds vehicles by VIN, crew-owned cars, odometer readings, today's vehicle |
| `get_mileage_report` | Miles, deduction by IRS rate period, reimbursement status, Form 4562 sheet, record checks |
| `mileage_settings` | Tracking on/off, IRS rates, lock/unlock a month, reimbursement pay period, reminders |
| `export_mileage_log` | The IRS mileage log as PDF, Excel, or CSV — saved, emailed, or downloaded |
| `mileage_reimbursement` | Crew reimbursement: status, submit, approve, return, mark paid, PDF statement |
| `review_mileage_log` | AI review of a date range — findings and proposed fixes, nothing changed |
| `apply_mileage_review_fix` | Applies (audited) or dismisses one review finding |
| `job_cancelled_on_arrival` | Records the visit so the drive counts, marks the job Cancelled, rebuilds the day |

*Not tax advice — your accountant confirms how to claim mileage.*

**Billing & collections**

| Tool | What it does |
|---|---|
| `create_invoice` | Generates an invoice from a completed job |
| `email_invoice` | Emails an existing invoice to the customer |
| `text_invoice` | Texts an existing invoice to the customer (requires SMS configured) |
| `email_receipt` | Emails a payment receipt after an invoice is marked paid |
| `text_receipt` | Texts a payment receipt after an invoice is marked paid (requires SMS configured) |
| `schedule_next_recurring_job` | Creates the next occurrence of a recurring job from a completed one |
| `get_ar_aging_report` | Lists unpaid invoices grouped by how overdue they are |

**Job Board — live updates**

| Tool | What it does |
|---|---|
| `get_board_updates` | Returns every row changed since a given timestamp (`WHERE last_edited_at > ?`) — the polling query behind the admin Job Board. Returns raw JSON for a UI, not the formatted text `read_job_spreadsheet` returns. See **Job Board** below. |

**Data portability — export, backup & restore**

| Tool | What it does |
|---|---|
| `export_to_excel` | Generates a fresh `.xlsx` snapshot of the whole job tracker from the live database — one sheet per table. One-way; never a write target. |
| `export_to_csv` | Generates one `.csv` per table (or a `tables=[...]`-scoped subset) — the lowest-common-denominator format for accountants and manual QuickBooks import. |
| `export_to_quickbooks_csv` | Same idea as `export_to_csv`, but Customers/Invoices columns are labeled with QuickBooks Online's own field names, so QBO's mandatory field-mapping screen goes faster. |
| `backup_job_database` | Makes a lossless, byte-faithful copy of the live `ai_prowler_jobs.db` via SQLite's own online Backup API — safe to run mid-write. Renamed from `backup_database` — this operates on the job tracker database, not the ChromaDB knowledge-base index, which has no backup/restore tool of its own. |
| `restore_job_database` | Replaces the live database with a previous backup — meant for moving to a new PC. Requires `confirm=True`; shows live-vs-backup record counts; always safety-backs-up whatever's currently live first. In server mode a non-empty live database also needs `replace_existing=True`. The one genuinely destructive tool in AI-Prowler. Renamed from `restore_database`. |

> **Server mode:** export, backup and restore are for the owner, managers and staff only — field crew are always refused.

> Export tools (`export_to_excel`/`export_to_csv`/`export_to_quickbooks_csv`) and backup/restore tools solve **different** problems — see **Data Portability** below for which to reach for.

### Importing from QuickBooks (Conversational Import)

AI-Prowler does not connect directly to QuickBooks. There are no QuickBooks buttons, OAuth flows, or logins in the app. Instead, imports happen conversationally through Claude, Muse, or Grok.

**How it works:**

1. In Claude.ai, open **Connectors** and connect **QuickBooks Online**.
2. Ask Claude, Muse, or Grok to import, by text or voice. Examples:
   - "Import my customers from QuickBooks into AI-Prowler"
   - "Pull last month's invoices from QuickBooks into AI-Prowler"
   - "Mark JOB-4099 as paid — the customer paid $180"
   - "Show me all unpaid invoices"
   - "Which customers owe me money?"

**What gets imported:**
- **Customers** — name, address, contact info, payment terms. Existing customers are matched (by phone, then name + email) and never duplicated. On matched customers, only blank fields are filled in — your service preferences (frequency, time windows, pricing) are never overwritten.
- **Invoices** — invoice details linked to the correct job and customer.
- **Payments and sales receipts** — applied to the matching invoice.

**Data out:** The `export_to_quickbooks_csv` tool writes a QuickBooks-ready CSV for your accountant or for importing back into QuickBooks.

**Where this is introduced:** The Jobs PWA onboarding wizard (Step 1) leads with "Import from QuickBooks (fastest start)" so new users see this option before manual entry.

### create_customer, create_quote, build_daily_route

`update_job_spreadsheet()` only ever edits a row that *already exists* — it can't add a brand-new customer or quote, and building a whole day's route from scratch (rather than one stop at a time) needs its own dedicated logic. These three tools cover that ground.

**`create_customer(updates, filepath="", backup=True)`** — appends a new row to the `Customers` sheet with an auto-generated `CustomerID` in `CUST-YEAR-NUMBER` form (e.g. `CUST-2026-1`): the year comes from the server clock, the number increments within the year, resets each January, and numbers are never reused. Always creates a new row; never use it to edit an existing customer (e.g. marking one inactive) — use `update_job_spreadsheet(sheet_name="Customers", ...)` for that instead.

> *"Add a new customer: Sunshine Grill, 501 Canal St, New Smyrna Beach FL 32168, phone 386-555-0142, biweekly pressure washing"*

**`create_quote(updates, filepath="", backup=True)`** — same append-with-auto-ID pattern for the `Quotes` sheet (`QuoteID (QTE-####)`). Does not compute totals/tax/discount math — pass the amounts you want written directly, mirroring the manual quoting workflow it replaces. To approve or edit an existing quote afterward, use `update_job_spreadsheet(sheet_name="Quotes", ...)`, never `create_quote` again (that would append a second, duplicate row).

> *"Create a quote for Sunshine Grill — pressure washing, $275, valid for 30 days"*
> *"Sunshine Grill accepted the quote — mark it approved"* (→ `update_job_spreadsheet`, not `create_quote`)

**`build_daily_route(route_date, crew="", departure_hour=7, accept_reorder=False, email_link=True, email_to="", backup=True)`** — builds the full optimized route for every job scheduled on a given date and writes it to `Route_Planner`, replacing whatever was there before (Route_Planner always shows exactly one day, never a history — see §10 "Sheets" above). What it does, end to end:

1. Finds every `Jobs_Schedule` row for `route_date` (optionally filtered to one `crew`).
2. Auto-geocodes any matching job missing `Latitude`/`Longitude` and writes the result back to that job's own row — no need to run `geocode_address()` separately first. A job whose address can't be geocoded is excluded from the route and clearly flagged, never silently dropped.
3. Computes the optimal visit order and real drive times (OSRM `/trip`, the same engine `optimize_route()` uses), starting and ending at the address from `get_home_address()`.
4. **Pre-flight savings check:** also computes the drive time for the jobs' *currently scheduled* order (by Start Time). If reordering to the optimal sequence would save 10+ minutes, the tool stops here and returns a comparison — Route_Planner is **not** written yet. Call it again with `accept_reorder=True` to proceed with the faster order.
5. Flags two kinds of scheduling problems as warnings (the route still builds either way — these are advisory, not a block): **LATE ARRIVAL** (the route's computed arrival at a stop is 10+ minutes after that job's own recorded Start Time) and **SCHEDULE OVERLAP** (two jobs that day have overlapping Start Time/Duration windows, independent of routing).
6. Writes the day's stops to `Route_Planner` with a tap-to-navigate link per stop, and **also** persists that same link onto each matched job's own `Jobs_Schedule` row (the `Route Map URL` column) — this is what lets the link survive Route_Planner later being rebuilt for a *different* date, and is what the Jobs App's "today's route" banner and Calendar day view read from.
7. Emails the route link by default (`email_link=True`) once the build succeeds. If email isn't configured, this is skipped with a plain note — the route still builds, and the link is still available as a clickable cell in Route_Planner and the Jobs App either way.

> *"Build the route for tomorrow"*
> *"Plan the route for September 22nd for Carlos"*

Uses the same free Nominatim/OSRM services as `optimize_route()` — no API key needed.

### Job Tracker Database (SQLite)

The job tracker's canonical live store is a SQLite database file, `ai_prowler_jobs.db`. Excel is available as a generated export (`export_to_excel()`) — see **Excel Export**, below — never a live file.

- Every write tool (`create_job`, `create_customer`, `create_quote`, `create_invoice`, `update_job_spreadsheet`, `log_time_entry`, `build_daily_route`, `schedule_next_recurring_job`) writes via a row-level SQLite transaction. Tool names, arguments, and return shapes are exactly what's documented throughout this section — nothing calling these tools (Claude, Muse, or Grok, voice commands, your own prompts) needs to think about the database underneath them.
- Concurrent writes to *different* rows happen in parallel — no whole-file lock. You (or an admin) can have the **Job Board** (see below) open and actively editing all day while field crew clock in/out, upload photos, and create jobs — none of it can block or corrupt anything else.
- The `Jobs_Schedule`/`Customers`/`Invoices`/`Quotes`/`TimeLog`/`Route_Planner`/`Settings`/`Services_Pricing` names live on as the tools' `sheet_name` argument and as table concepts — refer to them the same way in a prompt.
- Crew-scoping rules (field_crew sees only their own assigned jobs; the locked pricing fields on Customers; audit trail columns) apply exactly as documented throughout this section.
- No delete capability anywhere — "retire" means `Status = Inactive`, never destructive.

#### Excel Export

Call **`export_to_excel()`** any time you want a spreadsheet snapshot — one sheet per table, built from whatever's in the database right now. If you (or an accountant) edit that exported file and save it, **those edits go nowhere** — nothing ever reads changes back out of an export. Think of it the same way you'd think of a PDF export: useful to look at, print, or hand to someone, never something to write into.

#### Job Board

A live kanban/grid view of the day's jobs (Scheduled / In Progress / Completed columns), with drag-and-drop to reschedule or reassign.

- **Live updates via 1-minute polling.** The board calls `get_board_updates(since=...)` roughly every 60 seconds and refreshes only the rows that actually changed (clock-ins, photo uploads, completions, any edit) — no manual refresh needed, and no push/SSE infrastructure required.
- **Conflict handling: reload-and-redo, no silent auto-merge.** Every edit carries the row's `last_edited_at` from when it was loaded. If that row changed underneath since then, the write is rejected outright with a clear "this job was updated by [name] at [time] — reload and try again." There's no attempt at field-level merging — genuine same-field conflicts between two people are rare enough that an honest "someone beat you to it" is the right amount of complexity.
- **Personal mode gets the Job Board too — merged into one app, not split off.** In Server mode, the admin Job Board and the crew-facing Jobs App are naturally two different experiences for two different people. In Personal mode there's only ever one person, who is simultaneously admin and field crew — so Personal mode's app shows the Job Board and the crew tools (Clock, Photos, etc.) side by side in one unified navigation, with no role-based screen-hiding.
- **Server mode — each crew's route is independent.** Routes are keyed by date *and* crew, so each crew's stops live in their own independently addressable rows — building Sam's route never touches Vicki's, and admin/staff/manager can see every crew's route for the day at once.
- **No missed changes.** Change times are recorded to the millisecond, so two changes made within the same second (a job created and then marked In Progress straight away, say) both reach every open Board on the next poll.
- **A drag always sticks.** If you drag a card while the Board is still loading, refreshing (↻), or in the middle of its 60-second check, that load's result is from *before* your move — the Board recognises this and ignores it instead of putting the card back in its old column. The next check picks everything up.

#### Multi-day jobs and Working Days

A job can last more than one day — a roof, a fence, a renovation. Give it an **End Date** (or an **Est. Duration** with **Est. Duration Unit** = *day*, and the End Date is worked out for you), and the job appears on each of its days on the Calendar, on each day's route, and in each day's job list.

**Working Days** decides *which* of those days count. It's a row in the **Settings** sheet (Database tab → Settings, or ask Claude, Muse, or Grok), default **`Mon,Tue,Wed,Thu,Fri`**:

- A multi-day job is shown, routed and listed only on working days inside its span. The day it was **booked for** always counts, even if that's a Saturday.
- A job measured in days gets its End Date by counting working days — a 7-day job starting Monday ends the following Tuesday with Mon–Fri, but the following Monday with Mon–Sat.
- A job still open after its End Date carries over to the **next working day**, so it doesn't drop off the plan while it's running late.
- **Running behind on a project?** Add the weekend: `Mon,Tue,Wed,Thu,Fri,Sat,Sun`. Friendly forms work too — `Mon-Sat`, `Weekdays,Sat`, `Fri-Mon`, `All`. AI-Prowler stores it in one tidy form, and refuses anything it can't read (e.g. a typo like `Wendsday`) with a clear message instead of quietly falling back to Mon–Fri.
- **Changes apply immediately** — no restart and no reload. The server reads the setting fresh every time; saving it in the Jobs App shows *"✓ Working Days applied: …"*, and the Calendar and the Route tab's day list follow straight away (also on other phones the next time they open those screens).
- When the working days change, the End Date of every **open** job measured in days is recounted. Completed and cancelled jobs keep their history.
- In server mode, field crew can't open the Settings sheet, but their Calendar still uses the company's Working Days (through `get_working_days`).
- **In-app switch instead of a sheet edit (2026-10-02):** the Jobs app's Settings now offers a simple **weekday-only vs every-day** choice for Working Days — weekday-only saves `Mon,Tue,Wed,Thu,Fri`, every-day saves `Mon,Tue,Wed,Thu,Fri,Sat,Sun`, the same values the sheet row holds, so everything above applies either way.

#### Customer scheduling preferences & new-job autofill

Each customer record carries scheduling preferences that flow into new jobs, so they don't have to be retyped every visit:

- **Preferred Day(s)** — a Mon–Sun checkbox group on the customer (stored as `Monday/Friday`). When you pick a customer on a new job, its Preferred Day(s) carry over to the job — still editable there for one-off adjustments.
- **Pref. Time Start / Pref. Time End** — two separate columns (`H:MM AM/PM`); either end may be empty. A "before X" window is an empty start plus an end — e.g. start empty, end `10:00 AM` means "any time before 10:00 AM". When scheduling, a missing start or end falls back to the Settings working-hours start/end; the customer record itself stays as entered.
- **Schedule Type** — `Soft` (flexible, the route may move it) or `Hard` (fixed commitment), default `Soft`. New jobs inherit the customer's setting; you can still change it per job.
- Picking a customer on a new job also prefills **Window Opens/Closes** (from Pref. Time Start/End), **Est. Duration** (from Avg Job Duration), and **Service Type** — all editable on the job.

Two advisory warnings watch these preferences — they flag the issue, never block the save:

- **"Preferred day not met"** — the job has Preferred Day(s) set but is scheduled or routed on a day outside that list. Blank preferred days means no preference: no check, no warning.
- **"⚠️ outside window"** — a soft job's scheduled time falls outside its true Start Time / End Time window.

#### Recurring jobs — automatic next-job scheduling

Once a customer has a **Last Service Date**, the next visit schedules itself:

- The next job is created automatically with **Service Date = last service + the customer's Frequency interval**: Weekly +7 days, Biweekly +14, Monthly +1 month, Bi-Monthly +2, Quarterly +3, Semi-Annually +6, Annually +12.
- **Preferred Day(s) (2026-10-21):** if the customer has Preferred Day(s), that date moves **forward** to the next preferred weekday (never earlier) — a Weekly "Thursday" customer always gets a Thursday job, and a monthly rhythm doesn't creep. The Calendar's 🔮 projections follow the same rule. Blank or unreadable Preferred Day(s) = no change.
- It appears on the **Calendar** at its calculated date, and the customer's **Next Sched. Date** reflects it.
- The generated job carries the customer's scheduling preferences (schedule type, time window, duration, service type, preferred days) and is fully editable afterward — adjust or reschedule it like any job.
- One-time customers (blank or one-time Frequency) are skipped — nothing is generated for them.
- **Lead time:** the daily sweep creates jobs due within the next **14 days** (Settings → `Recurring Job Lead Time (days)`), so the rolling 2-week Calendar view stays populated with upcoming recurring work. Overdue recurring customers always generate their next job regardless of lead time.

#### No Sales Tax (tax-exempt jobs)

Some jobs are tax-exempt — resale, nonprofit, out-of-state work. Mark the job itself and the $0 flows through everywhere on its own:

- **Check the box on the job.** In the Jobs App, open the job's edit popup — right after **Payment Status** you'll find the **🚫🧾 No Sales Tax** checkbox. Check it for a tax-exempt job. (Asking Claude, Muse, or Grok or using the tools: it's the `No Sales Tax` column on the job row — `1` = exempt, `0` = taxable, default `0`.)
- **Invoices store $0.00 tax.** When the invoice is created, tax is computed as `(quote − discount) × rate` — for an exempt job that's `$0.00`, and the invoice confirmation shows **"Tax (exempt): $0.00"**. Tax is frozen at invoice creation, so unchecking the box later won't rewrite an invoice you've already sent.
- **Receipts follow automatically.** Receipts pull the tax from the stored invoice, so the $0 carries through with nothing extra to do.
- **Where you'll see it.** Tax-exempt jobs get a **🚫🧾** badge on their Board cards. In **Database → Jobs**, the **Tax Disabled** column (right after the Tax column) shows ✓ for exempt jobs, — for taxable ones.

#### Email Route On Approve


Whether approving a route also emails it out automatically. A Settings-sheet row (Database tab → Settings, or ask Claude, Muse, or Grok) — a simple on/off toggle, **`Enabled`** or **`Disabled`** (default):

- **Disabled (default)** = approving a route never emails it. When you want the route in your inbox, use the **📧 Email Approved Route Now** button on the Jobs page or the Route tab — it sends an approved route on request, any time, and it works regardless of this setting.
- **Enabled** = the route results + link are emailed automatically each time a route is approved.
- Only an **approved** route can ever be emailed — a just-built route is never approved, so trying to email one reports "Email is only allowed for approved routes — approve the route first" instead of sending.
- **Server mode:** the auto-email goes to the requesting user's own email (Admin → Users). The manual button lets any crew member fetch their own copy of an admin-approved route even with this Disabled.
- **Personal mode:** the auto-email uses the SMTP recipient configured in Email Configuration (see §6.5).

#### Customer Reminder Email Enabled

The master switch for sending customer reminders by email. A Settings-sheet row — **`Enabled`** (default) or **`Disabled`**:

- **Enabled (default)** = the **Reports → Customer Reminders** screen's **"Email Selected"** button works normally (and `send_customer_reminders` with `channel=email` sends).
- **Disabled** = that button is grayed out and the send is refused with a clear message — no email goes out.
- Independent of **Customer Reminder SMS Enabled** — either channel, both, or neither can be on.
- This does *not* touch the daily digest (**Customer Reminder Daily Digest**) — that one only ever emails the owner, never a customer.

#### Customer Reminder SMS Enabled

The master switch for sending customer reminders by text. A Settings-sheet row — **`Enabled`** (default) or **`Disabled`**:

- **Enabled (default)** = the **Reports → Customer Reminders** screen's **"Text Selected"** button works normally (and `send_customer_reminders` with `channel=sms` sends).
- **Disabled** = that button is grayed out and the send is refused with a clear message — no text goes out.
- Independent of **Customer Reminder Email Enabled** — either channel, both, or neither can be on.
- Even when Enabled, you still need an SMS provider configured in **Settings → SMS / Text Messaging** (Section 11) for anything to actually send.

#### Route Origin Mode

Where your routes start and end. A Settings-sheet row with two values — **`Jobs Only`** (default) or **`Company Location`** (added 2026-09-29):

- **Jobs Only (default)** = the route is your scheduled jobs in order. Your home address counts as the start and end for mileage, but the phone's tap-to-navigate link starts from your live GPS location (which is not a stop), visits each job, and ends at your home address.
- **Company Location** = the **Start/End Address** below is added as the first and last stop of the route. The navigation link starts from your live GPS location, goes to the Start/End Address, then your jobs, then back to the Start/End Address — and on to your home address (if you decide not to go home, just end the route manually).
- The Start/End Address can be different from the **Business Address** — your yard, office, or shop isn't always where the invoices say you are.
- Not to be confused with `build_daily_route()`'s `origin` *tool parameter* — that's a per-call routing input; this setting is the standing choice for where your routes begin and end.

#### Start/End Street Address

The street line of the start/end address used when **Route Origin Mode** is set to **Company Location**. A plain Settings-sheet row — not a toggle, so there's nothing to switch on or off; just fill it in once (with the City/State/ZIP rows below). The Route Origin Mode form re-saves the current values automatically when Company Location mode is used, so switching modes won't lose them.

#### Start/End City

The city part of the start/end address (see **Start/End Street Address** above). A plain Settings-sheet row, not a toggle — only used when **Route Origin Mode** is **Company Location**, and re-saved automatically by the Route Origin Mode form in that mode.

#### Start/End State

The state part of the start/end address (see **Start/End Street Address** above). A plain Settings-sheet row, not a toggle — only used when **Route Origin Mode** is **Company Location**, and re-saved automatically by the Route Origin Mode form in that mode.

#### Start/End ZIP

The ZIP part of the start/end address (see **Start/End Street Address** above). A plain Settings-sheet row, not a toggle — only used when **Route Origin Mode** is **Company Location**, and re-saved automatically by the Route Origin Mode form in that mode.

#### Week Plan Distance (miles)

*(New 2026-10-22.)* How close two jobs must be — straight-line miles — to count as "near each other" for the Jobs app's **🗓️ Plan Week with Any AI** (Section 25 → Route). Default **5**. Make it smaller (e.g. `2`) to only pair jobs on the same few streets, or larger (e.g. `10`) for a spread-out service area. Any number from 0.1 to 100; anything outside that is clamped, and a blank or unreadable value means 5. Change it in the Jobs app's Database → Settings, the Setup Center's **Crew routes** step, or by asking Claude, Muse, or Grok. It only decides which jobs are suggested as pairs — it never moves anything by itself.

### Job Tracker Database — File Layout Reference

> **Column headers are what `update_job_spreadsheet()` and `read_job_spreadsheet()` match on — do not rename headers or the tools will fail to find the right columns.** This is the sheet/column layout the SQLite tables mirror, and it's what any export uses too.

#### Server Mode: One Shared Job Database

There is exactly **one** job database, `ai_prowler_jobs.db`, and every server-mode user — every role — reads and writes it. It lives in AI-Prowler's own data folder on the server (`.ai-prowler\jobs_database\` in the home folder of the Windows account the server runs as), deliberately away from Documents/OneDrive so a sync client can never interfere with it. There is no setting for it and no per-user copy; the whole crew always stays in sync.

**Personal mode:** the same single database in your own `.ai-prowler\jobs_database\` folder.

**Server mode:** any `filepath` argument a tool is given is **ignored** — every call uses the one shared database.

**Row-level scoping:** what a user *sees* inside that database depends only on their role. `read_job_spreadsheet`, `get_board_updates`, `update_job_spreadsheet`, `log_time_entry`, `email_invoice` and the route tools restrict **field_crew** to the rows tied to their own name — `Jobs_Schedule` rows where `Crew / Technician` matches them, their own clock-ins in `TimeLog`, and their own route in `Route_Planner`. A blank crew field is treated as unassigned, not as "visible to everyone." Owner, manager and staff (the crew-lead tier) are never restricted. Full table: **Section 9 → Roles and Scopes in the Jobs App**.

> Older versions (spreadsheet era) let you give a user their own tracker by dropping a `<user_id>.xlsx` file next to the master. That no longer exists — v9.2 removed the last of it.

**Concurrent writes:** handled at the row level by SQLite (see **Job Tracker Database (SQLite)** above). Two crew members writing to *different* rows proceed in parallel — no queuing, no waiting on each other. Two writes to the exact *same* row are resolved safely and in order (SQLite's own row-level locking), and the Job Board's stale-write rejection (reload-and-redo, no silent auto-merge) is what surfaces a genuine same-row conflict to the person making the second edit, rather than either silently overwriting the other.

#### The Jobs App (Server Mode)

Beyond talking to Claude, Muse, or Grok directly, each server-mode employee also gets a dedicated mobile app screen for the field — reachable at `/jobs/` on your tunnel URL, installable to the phone's home screen like any other app ("Add to Home Screen," no app store).

- **Filtered by role** — field crew see only their own jobs, using the exact same row-level scoping described above; owner, manager and staff see every crew's jobs. Full table: **Section 9 → Roles and Scopes in the Jobs App**.
- **Clock in / clock out**, **attach job photos** straight from the camera, and **email invoices** — all without opening a Claude, Muse, or Grok conversation.
- **Log in once.** An employee enters their name and personal token the first time they open the app; the login persists (stored on the device, not tied to the browser tab or app staying open) until they tap **Sign Out / Change Device** in the app's profile screen, or until the app goes **unused for 30 days** — then it simply asks them to sign in again. Closing or restarting the app never signs them out. (A server restart ends the Jobs app's sign-in too; Lexi's own sign-in is kept over a restart.)
- **Personal mode** gets the same app and the same one-time login screen, but checks the entered password against the single owner token fetched automatically from AI-Prowler's own config — nothing to set up per employee, since there's only one user.

The Jobs PWA App and talking to Claude, Muse, or Grok directly are two paths into the same data, not two separate systems — an employee can clock in from the app in the truck, then later ask Claude, Muse, or Grok "what's my schedule tomorrow?" from the same phone's browser, and both are reading and writing the identical job tracker database.

> **Full tab-by-tab reference, setup, and every feature (including today's route banner, Calendar route indicators, and the Sheet tab's refresh button and clickable map links):** **Section 25 — Jobs PWA App**.

#### Sheets

| Sheet name | Purpose |
|---|---|
| `Customers` | Customer master list — addresses, service type, frequency, email, phone, carrier, access notes |
| `Jobs_Schedule` | All service appointments with route, weather, billing, and status columns |
| `Route_Planner` | ONE day's optimized route at a time per crew, not a history — rebuilt from scratch by `build_daily_route()` each time it's called for a given date+crew (see §10 above); previous rows for that same crew/date are cleared, not appended to. Routes are keyed by date *and* crew, so building one crew's route never touches another crew's route for the same day — see **Job Board** above. |
| `Quotes` | Estimates sent to customers before booking |
| `Invoices` | Billing, payment tracking, AR aging |
| `TimeLog` | Clock-in/clock-out per job via `log_time_entry()` |
| `QB_Daily_Export` | Daily export rows for QuickBooks / accounting software import |
| `Services_Pricing` | Service catalog with base prices, multipliers, and tax categories |
| `AI-Prowler_Commands` | Quick-reference Claude, Muse, or Grok prompt cheat sheet |

---

#### Data Portability — Export, Backup, Restore

Two distinct capabilities cover "give my data to my accountant," "get this into QuickBooks," "back this up," and "move to a new PC" — pick the one that matches what you're doing:

**Capability A — Export for humans/other software** (lossy-by-design, one-way, never a write target):

| Need | Tool | Notes |
|---|---|---|
| Hand data to an accountant / tax preparer | `export_to_excel()` | One workbook, one sheet per table — usually all a bookkeeper needs |
| Same, but as plain files | `export_to_csv()` | One `.csv` per table; scope with `tables=[...]` if you only need a couple |
| Import into QuickBooks Online | `export_to_quickbooks_csv()` | Customers/Invoices columns pre-labeled with QBO's own field names — QBO's own "map your fields" screen still appears (that's built into QBO's importer, not something any export can skip), but the mapping is fast because the column names already match |

**Capability B — Backup/Restore** (lossless, round-trippable, operates on the database file itself):

| Need | Tool | Notes |
|---|---|---|
| Keep a safety backup | `backup_job_database(destination_path="")` | Uses SQLite's own online Backup API — safe to run even while the database is being actively written to. Defaults to `backup/AI-Prowler-Backup-<timestamp>.db` next to the live database if no destination is given. |
| Move to a new PC | `backup_job_database()` on the old PC → copy that one file → `restore_job_database(<path>, confirm=True)` on the new PC | A full-database restore *is* the migration — there's no separate migration wizard. The new PC's database is empty, so no extra step is needed. |
| Recover from a bad state | `restore_job_database(backup_path, confirm=True)` (server mode: plus `replace_existing=True`) | Always takes a safety backup of whatever's currently live **before** overwriting it, and validates the incoming file actually looks like an AI-Prowler database first. Requires `confirm=True` — a first, unconfirmed call makes no changes and shows the live-vs-backup record counts. In server mode, a live database that already has records is only replaced when `replace_existing=True` is passed as well. |

> **Restore safety (server mode):** restore is meant for setting up a new PC. If the server's job database already has jobs, customers, invoices, quotes, time entries or route stops, restoring would wipe them. So: through Claude, Muse, or Grok, a restore is refused unless you explicitly say to wipe the current data; with the ♻️ Restore from Backup button, you see both record counts and must type **REPLACE** to go ahead. Either way a safety copy of the current data is made first. Only the owner, managers and staff can export, back up or restore — field crew are always refused.

> **Automatic backups:** on and daily unless you change it. See *⏰ Automatic Backups* just below. They, and the copy made before a restore, are the only backups AI-Prowler makes by itself; deleting or changing a record makes none.

**Where each app's backups are (since 2026-12-26):** each one is with the app it belongs to.

| App | Where | What it covers |
|---|---|---|
| Jobs App and CRM | 🏢 Small Business tab → **🗄️ Jobs App — Data & Backups**, right under the Jobs App's settings | One database for both. The CRM section shows the same status and a button that goes there. Downloaded bid documents aren't included. |
| Service Desk | 🏢 Small Business tab → Service Desk settings → **Data & backups** | Tickets, their photos and documents, and the settings |
| HR (server only) | 🏢 Small Business tab → **👥 HR — Backups**, right under the HR apps, and HR Admin → Settings → Backups | Every employee's record and documents |
| Estimator | 🏗 Estimator tab → **💾 Data and backups** | Estimates, measurements, prices and settings. Automatic and daily unless you change it. Plan files aren't in it. |

**"🗄️ Jobs App — Data & Backups" (🏢 Small Business tab):**

- The database itself has no folder setting — it always lives in `.ai-prowler\jobs_database\` (see *Server Mode: One Shared Job Database* above).
- **Share your data:** 📤 Export to Excel · 📄 Export to CSV · 📖 Multi-Employee & QuickBooks Guide
- **Backup & Restore:** 🗄️ Backup Now · ♻️ Restore from Backup (shows how many records are live now and in the backup; in server mode a non-empty database needs you to type REPLACE)
- **⏰ Automatic Backups** (2026-12-26): **on, and daily, unless you change it.** Pick daily, weekly or monthly, or switch it off; a line shows when the last one was made. AI-Prowler must be open; if it was closed that day it catches up, and a backup that didn't work is tried again every hour. **📂 Open backups folder** shows the files.
  - **What is kept:** automatic backups (`…-auto.db`): the last 14 days, 8 weeks and 12 months. The copy made before a restore (`…-before-restore.db`): 30 days. Your own Backup Now copies, and copies made before this version, are never deleted.
  - These backups are on the same PC as your jobs. Now and then, save a **Backup Now** to a USB drive or another computer.

---

#### Customers sheet columns

| Column | Description | Example |
|---|---|---|
| `CustomerID (CUST-YYYY-N)` | Unique customer ID — referenced by Jobs_Schedule and Invoices. Year-numbered: the year comes from the server clock, the number increments per year, resets each January, and numbers are never reused. | `CUST-2026-1` |
| `Customer Type Comm/Res` | Commercial or Residential | `Commercial` |
| `Company Name` | Company name (commercial customers) | `Sunshine Realty LLC` |
| `First Name` | Contact first name | `Karen` |
| `Last Name` | Contact last name | `Walsh` |
| `Phone` | Primary phone number | `386-555-0101` |
| `Email` | Customer email — used by `send_email()` for lookup by name | `karen@sunshine.com` |
| `Street Address` | Street — used by `geocode_address()` and `optimize_route()` | `125 Harbor Blvd` |
| `City` | City — used for geocoding | `New Smyrna Beach` |
| `State` | State | `FL` |
| `ZIP` | ZIP — used for geocoding | `32168` |
| `Service Type(s) Win/Press/Both` | Services this customer receives | `Both` |
| `Frequency` | How often the customer is serviced — drives automatic recurring-job scheduling (Weekly +7 days, Biweekly +14, Monthly +1 month, Bi-Monthly +2, Quarterly +3, Semi-Annually +6, Annually +12). Short codes W/BW/M/BM/Q/SA/A also accepted. | `Monthly` |
| `Schedule Type` | `Soft` (flexible — the route can move it) or `Hard` (fixed commitment). New jobs inherit it; changeable per job. | `Soft` |
| `Preferred Day(s)` | Preferred service days, picked from a Mon–Sun checkbox group | `Monday/Friday` |
| `Pref. Time Start` | Preferred window start (`H:MM AM/PM`), or empty for "no start requirement" | `7:00 AM` |
| `Pref. Time End` | Preferred window end (`H:MM AM/PM`), or empty for "no end requirement" | `10:00 AM` |
| `Avg Job Duration (min)` | Typical job length for scheduling | `90` |
| `Standard Quote ($)` | Default quote amount | `350` |
| `Discount (%)` | Default discount percentage (decimal) | `0.1` (= 10%) |
| `Gate Code / Access Notes` | Entry instructions for field crew | `Gate code 4421` |
| `On-Site Contact` | Who to ask for on arrival | `On-site mgr: Tom` |
| `Cell Carrier` | Legacy field — not read by `send_sms()`. The email-to-SMS carrier-gateway path this supported was removed (see §6.4 → SMS & WhatsApp Tools); `send_sms()` now sends via a configured Twilio/SignalWire/Vonage provider using the `Phone` column instead. | `Spectrum Mobile` |
| `SMS Gateway` | Legacy field — not read by `send_sms()`, for the same reason as `Cell Carrier` above. | `@mypixmessages.com` |
| `Status Active/Inactive` | Whether customer is currently active | `Active` |

---

#### Jobs_Schedule sheet columns

| Column | Description | Example |
|---|---|---|
| `JobID (JOB-####)` | Unique job ID — linked to Invoices and TimeLog | `JOB-0001` |
| `CustomerID (Customers!A)` | Foreign key to Customers sheet | `CUST-0001` |
| `Customer Name / Company` | Display name | `Sunshine Realty LLC` |
| `Customer Type` | Commercial or Residential | `Commercial` |
| `Street Address` | Address for geocoding and routing | `125 Harbor Blvd` |
| `City` | City | `New Smyrna Beach` |
| `State` | State | `FL` |
| `ZIP` | ZIP | `32168` |
| `Latitude (AI Geocode)` | Auto-filled by `geocode_address()` | `28.9831` |
| `Longitude (AI Geocode)` | Auto-filled by `geocode_address()` | `-80.8512` |
| `Service Date` | Scheduled date (YYYY-MM-DD) | `2026-03-30` |
| `Day of Week` | Auto-filled day name | `Monday` |
| `Start Time` | Scheduled start (`H:MM AM/PM`) | `8:00 AM` |
| `End Time` | Scheduled end (`H:MM AM/PM`) | `9:30 AM` |
| `Schedule Type` | `Soft` (flexible) or `Hard` (fixed commitment) — inherited from the customer on new jobs, changeable per job | `Soft` |
| `Preferred Day(s)` | Preferred service days, inherited from the customer. Scheduling or routing the job on another day raises a "preferred day not met" warning; blank means no preference, no warning. | `Monday/Friday` |
| `Service Type` | Window / Pressure / Both | `Window` |
| `Service Details / Notes` | Job-specific instructions or scope | `Full exterior — 12 windows` |
| `Crew / Technician` | Assigned crew member | `Mike C.` |
| `Est. Duration (min)` | Estimated job time | `90` |
| `Actual Duration (min)` | Filled by `log_time_entry()` after completion | `86` |
| `Route Stop #` | Stop order in optimized route — filled by `optimize_route()` | `1` |
| `Route Map URL` | Google Maps link — filled by `build_maps_url()`, or persisted here per-job by `build_daily_route()` so the link survives Route_Planner later being rebuilt for a different date | `https://maps.google.com/...` |
| `Weather Check` | Weather note — filled by `get_weather()` | `Partly cloudy 81°F` |
| `Job Status` | Scheduled / In Progress / Complete / Cancelled | `Scheduled` |
| `Quote Amount ($)` | Original quoted price | `350` |
| `Actual Amount ($)` | Final charged amount (Quote − Discount) | `350` |
| `Discount Applied ($)` | Dollar discount applied | `0` |
| `Tax (7%)` | Tax amount | `24.50` |
| `Invoice Total ($)` | Quote − Discount + Tax | `374.50` |
| `Recurrence (W/BW/M/Q/OT)` | Weekly / Biweekly / Monthly / Quarterly / One-Time | `Monthly` |
| `InvoiceID (INV-####)` | Linked invoice | `INV-0001` |
| `Invoice Sent Date` | Date invoice was emailed to customer | `2026-03-30` |
| `Payment Status` | Unpaid / Paid / Overdue | `Unpaid` |
| `No Sales Tax` | `1` = tax-exempt job — invoices compute $0 tax (total = quote − discount only); shows a 🚫🧾 badge on Board cards | `0` |

---

#### Invoices sheet columns

| Column | Description | Example |
|---|---|---|
| `InvoiceID (INV-####)` | Unique invoice ID | `INV-0001` |
| `JobID (JOB-####)` | Linked job | `JOB-0001` |
| `CustomerID` | Linked customer | `CUST-0001` |
| `Customer Name / Company` | Display name | `Sunshine Realty LLC` |
| `Customer Type` | Commercial or Residential | `Commercial` |
| `Invoice Date` | Date invoice was created | `2026-03-30` |
| `Due Date (Net 30)` | Payment due date (Invoice Date + 30 days) | `2026-04-29` |
| `Service Date` | Date service was performed | `2026-03-30` |
| `Service Type` | Window / Pressure / Both | `Window` |
| `Description` | Invoice line description | `Exterior window cleaning — 12 windows` |
| `Subtotal ($)` | Pre-discount amount | `350` |
| `Discount ($)` | Dollar discount applied | `35` |
| `Taxable Amt ($)` | Subtotal − Discount | `315` |
| `Tax 7% ($)` | Tax on taxable amount | `22.05` |
| `TOTAL DUE ($)` | Taxable Amt + Tax | `337.05` |
| `Amount Paid ($)` | Payment received to date | `0` |
| `Balance Due ($)` | Total Due − Amount Paid | `337.05` |
| `Payment Status` | Unpaid / Paid / Partial | `Unpaid` |
| `Payment Date` | Date payment was received | *(blank until paid)* |
| `Payment Method` | Cash / Check / Card / Square / Zelle | *(blank until paid)* |
| `Days Overdue (AI-AR)` | Auto-calculated by `get_ar_aging_report()` | `0` |

---

#### Quotes sheet columns

| Column | Description | Example |
|---|---|---|
| `QuoteID (QTE-####)` | Unique quote ID | `QTE-0001` |
| `CustomerID` | Linked customer | `CUST-0001` |
| `Customer Name / Company` | Display name | `Sunshine Realty LLC` |
| `Customer Type` | Commercial or Residential | `Commercial` |
| `Address` | Service address | `125 Harbor Blvd` |
| `City` | City | `New Smyrna Beach` |
| `Quote Date` | Date quote was created | `2026-03-25` |
| `Valid Until` | Quote expiry date | `2026-04-25` |
| `Service Type` | Window / Pressure / Both | `Window` |
| `Service Description` | Scope of work | `Full exterior — 12 windows` |
| `Sq Ft / Units` | Area or unit count for pricing basis | `12` |
| `Unit Price ($)` | Per-unit price | `25` |
| `Labor Cost ($)` | Labor cost component | `200` |
| `Materials ($)` | Materials cost | `0` |
| `Discount (%)` | Discount percentage (decimal) | `0.1` |
| `QUOTE TOTAL ($)` | Calculated total | `300` |
| `Status (Open/Approved/Declined)` | Quote outcome | `Open` |

---

#### TimeLog sheet columns

| Column | Description | Example |
|---|---|---|
| `EntryID` | Unique time entry ID | `TE-0001` |
| `JobID` | Linked job | `JOB-0001` |
| `Customer Name / Company` | Display name | `Sunshine Realty LLC` |
| `Date` | Date of work | `2026-03-30` |
| `Clock In (HH:MM:SS)` | Start time — written by `log_time_entry()` | `08:02:15` |
| `Clock Out (HH:MM:SS)` | End time — written by `log_time_entry()` | `09:28:44` |
| `Elapsed (min)` | Auto-calculated: (Out − In) × 1440 | `86` |
| `Crew / Technician` | Who performed the work — personal mode: pulled from the job's assignment; server mode: the actual calling user's name | `Mike C.` |
| `Notes` | Entry source / notes | `Clocked via AI-Prowler log_time_entry` |
| `Logged By (User ID)` | Server mode only — the calling user's ID, used to enforce that only the person who clocked in can clock out that entry | `jake-r` |

To log time: *"Clock me in on job JOB-0003"* → Claude, Muse, or Grok calls `log_time_entry()` and writes a new row. *"Clock out"* → Claude, Muse, or Grok fills the Clock Out time and calculates Elapsed automatically. The job must be specified precisely enough to match exactly one row in Jobs_Schedule — a vague identifier matching several jobs returns a list of candidates instead of guessing.

---

#### update_job_spreadsheet() — Column name reference

When Claude, Muse, or Grok writes back to the job tracker, it matches on the **exact column header text** — the same field labels shown on the Jobs PWA App's own edit forms. Multi-line headers (carried over from the original Excel template) use `\n`. Most commonly updated columns:

```python
{
"Job\nStatus":               "Complete",
"Actual\nDuration (min)":    86,
"Actual\nAmount ($)":        185.00,
"Discount\nApplied ($)":     0,
"Payment\nStatus":           "Paid",
"Invoice\nSent Date":        "2026-06-25",
"Route Stop #":   1,
"Latitude\n(AI Geocode)":    28.9831,
"Longitude\n(AI Geocode)":   -80.8512,
"Route Map URL\n★ AI Prowler": "https://maps.google.com/...",
"Weather Check\n★ AI Prowler": "Partly cloudy 81°F",
}
```
### Typical Small Business Contractor Workflow

The following is a recommended day-to-day workflow for a small contracting business using AI-Prowler and the Jobs PWA App as the day-to-day view of the job tracker. Claude, Muse, or Grok handles the data work; you focus on the jobs.

---

**Step 1 — Morning Planning (5 minutes, from your phone)**

Tell Claude, Muse, or Grok:
> *"What jobs do I have today?"*

Claude, Muse, or Grok calls `read_job_spreadsheet` with today's date filter and reads back your schedule — customer names, addresses, service types, and any notes.

Then tell Claude, Muse, or Grok:
> *"Optimize my route for today and give me a Google Maps link."*

Claude, Muse, or Grok calls `geocode_address` for each stop, calls `optimize_route` to solve the Traveling Salesman Problem, then calls `build_maps_url` to generate a tap-to-navigate link with all stops pre-loaded in optimal order. Tap the link on your phone — it opens directly in Google Maps or Apple Maps.

---

**Step 2 — Weather Check**

Tell Claude, Muse, or Grok:
> *"What's the weather for my area today? Any rain?"*

Claude, Muse, or Grok calls `get_weather` and flags any rain probability ≥ 50% so you can decide whether to reschedule outdoor work.

---

**Step 3 — At the Job Site (from your phone)**

Before starting work, Claude, Muse, or Grok can answer questions about the customer, the job history, or the service type — all from your indexed knowledge base.

If you need to send the customer a message:
> *"Send Mike Johnson a text that we're 20 minutes out."*

Claude, Muse, or Grok calls `send_sms`, looks up Mike in the Customers sheet, finds his cell number and carrier, and sends the message. If Mike replies, `check_sms_replies` will show his response.

---

**Step 4 — Job Completion**

When the job is done, tell Claude, Muse, or Grok:
> *"Mark the Johnson job complete. I charged $185, took 2 hours."*

Claude, Muse, or Grok calls `update_job_spreadsheet` to update the row: status = complete, actual amount = $185, duration = 2 hours — the same change reflected instantly on the Jobs PWA App's Board and Database tabs. It auto-backs up the database before writing.

---

**Step 5 — Invoice or Quote**

Tell Claude, Muse, or Grok:
> *"Send the Johnson invoice to mike.johnson@email.com."*

Claude, Muse, or Grok calls `send_email` with the invoice details. If you have a generated invoice file, Claude, Muse, or Grok calls `send_file` to attach it.

---

**Step 6 — End of Day Debrief**

Tell Claude, Muse, or Grok:
> *"Log what I learned today — that pressure washing aluminum siding needs lower PSI or it dents."*

Claude, Muse, or Grok calls `record_learning` and stores it in the self-learning knowledge base, stamped with your name. Next time a siding job comes up, Claude, Muse, or Grok will recall this automatically.

---

**Step 7 — Add a New Customer**

When you land a new customer:
> *"Add a new customer: Sarah Connelly, 456 Oak St, Orlando FL 32801. Window cleaning, monthly service. Cell: 407-555-1234, Carrier: Verizon."*

Claude, Muse, or Grok calls `create_customer()` and appends the new record to the Customers sheet, including the phone number and carrier for future SMS messaging.

---

**Step 8 — Quote, Then Build the Day's Route**

Before booking a job, send a quote:
> *"Create a quote for Sarah Connelly — window cleaning, $185, valid for 30 days."*

Claude, Muse, or Grok calls `create_quote()`. Once she accepts:
> *"Sarah accepted — mark the quote approved and schedule the job for next Tuesday."*

When the day arrives, instead of manually chaining `geocode_address` → `optimize_route` → `build_maps_url` for each job (Step 1 above), one call handles the whole day:
> *"Build today's route."*

Claude, Muse, or Grok calls `build_daily_route()` — it geocodes anything missing automatically, computes the optimal order and real drive times, flags any job that's now running late or overlapping another, writes the route to Route_Planner with a tap-to-navigate link on every stop, and emails you the link. See §10 above for the full behavior, including the pre-flight savings check if your jobs' scheduled times aren't already in the fastest order.

---

**Example Claude, Muse, or Grok Prompts Quick Reference**

| What you want | What to say to Claude, Muse, or Grok |
|---|---|
| Today's schedule | "What jobs do I have today?" |
| Optimized route | "Optimize my route for today and give me a navigation link" |
| Weather check | "What's the weather for [city] today? Any rain?" |
| Mark job complete | "Mark the [customer] job done, I charged $[amount], took [X] hours" |
| Send customer a text | "Text [customer name] that [message]" |
| Check for replies | "Any replies from [customer name]?" |
| Send invoice by email | "Email the invoice to [customer email]" |
| Log a lesson | "Remember that [lesson about the job]" |
| Find past job info | "What did we do last time at the Johnson property?" |
| Add a new customer | "Add customer: [name], [address], [service type], [phone], [carrier]" |
| Get a quote ready | "Create a quote for [customer] for [service] at $[amount]" |

---

## 11. SMS & WhatsApp Messaging

### Overview

AI-Prowler supports full two-way SMS and WhatsApp messaging. Field crew can send and receive messages from Claude.ai on their phone — no separate app or desktop required. This includes a configurable outbound message footer, a HELP auto-reply, and a website SMS-consent capture widget so a business can collect opt-ins directly from their own site.

### Provider Support

AI-Prowler uses a provider abstraction layer. Switching between SMS providers is a configuration change, not a code change:

| Provider | Type | Notes |
|---|---|---|
| Twilio | SMS + WhatsApp | Most feature-complete. Recommended. |
| SignalWire | SMS | Twilio-compatible API. Cheaper at volume. Drop-in replacement. |
| Vonage | SMS | Good international coverage. |
| WhatsApp Business API | WhatsApp | Via Twilio. Works worldwide. No carrier gateway issues. |

### Setting Up Twilio for Your Business

This walks through connecting a real Twilio account to AI-Prowler from scratch, in the GUI's **Settings → SMS / Text Messaging** tab.

1. **Create a Twilio account** at [twilio.com/try-twilio](https://www.twilio.com/try-twilio) — trial credit is available, no upfront payment required to start testing.
2. **Get a phone number.** In the Twilio Console, go to Phone Numbers → Buy a Number. Toll-free and local (long code) numbers both work; a toll-free number typically activates faster but has the HELP-keyword limitation described below.
3. **Find your credentials.** On the Twilio Console home page, note your **Account SID** (starts with `AC...`) and **Auth Token** (click "Show" to reveal it) — both live under Account Info on the dashboard.
4. **Enter everything in AI-Prowler.** Open Settings → SMS / Text Messaging, select **Twilio** as the provider, check **Enable SMS Messaging**, then paste the Account SID, Auth Token, and From Number (your new Twilio number, in `+1XXXXXXXXXX` format).
5. **Test outbound.** Enter your own phone number in "Test recipient" and click **Send Test SMS**. If a text arrives, sending works.
6. **Save Config.**
7. **Copy the Inbound Webhook URL.** The same settings panel shows a unique webhook URL for your install (e.g. `https://your-tunnel-domain.ai-prowler.com/sms-webhook`). Click Copy.
8. **Paste it into Twilio.** In the Twilio Console, open your phone number → Messaging Configuration → "A message comes in" → paste the copied URL, set the method to **HTTP POST**, and save.
9. **Test inbound.** Text your Twilio number from your own phone, then ask Claude, Muse, or Grok "check my SMS inbox" (`check_sms_inbox` in personal mode, `check_sms_replies` in server mode). The message should appear within seconds — no polling delay.

### The 🧙 Twilio setup wizard (2026-12)

The wizard does most of the steps above for you. Open it from **Settings → 📱 SMS / Text Messaging → 🧙 Twilio setup wizard**. It sets up a Twilio account **in your own name**, so Twilio bills you directly. It also sets up everything the Service Desk's phone assistant and texts need from Twilio. When you close it, the SMS boxes in Settings reload with the keys and number it saved.

It has nine steps. A step only turns ✅ after AI-Prowler has checked it with Twilio. Typing "done", or the AI saying so, never counts. Your business details for step 6 start from the Jobs app's Settings (business name, phone, email, address and website).

| Step | You do | The wizard does |
| --- | --- | --- |
| 1. Twilio account | Sign up at twilio.com | Opens the sign-up page and checks the Account SID you paste |
| 2. Keys | Paste the Account SID and Auth Token (the token box hides it) | Tests them with Twilio and saves them where the rest of AI-Prowler reads them |
| 3. Upgrade | Add a card in Twilio and turn on auto-recharge | Checks with Twilio that the account is paid, and shows the balance |
| 4. Phone number | Pick toll-free (recommended) or an area code | Lists five numbers, then buys the one you pick after you say yes to the monthly price |
| 5. Connect | Nothing | Points the number's calls, texts and call status callback at AI-Prowler (`/voice-webhook`, `/sms-webhook`, `/voice-status`), then reads them back and checks the number can take calls |
| 6. Texting approval | Fill in your business details once | **Toll-free:** checks the details, then submits toll-free verification after you say yes, and follows the status. **Local number (10DLC):** asks a few more questions (kind of company, industry, your title), then registers in two paid steps, each after a yes to its price — your business (the brand, about $4.50 once), and once that's approved, the texting campaign (about $15 once plus about $1.50 a month). Either way, if Twilio rejects something the wizard shows the reason so you can fix the details and resubmit |
| 7. Natural voice | Tick the AI/ML box in Twilio | Watches Twilio's error log for error 95250 (the box isn't ticked) |
| 8. Spending alert | Choose a monthly amount | Creates a Twilio usage trigger at that amount. When it fires, AI-Prowler emails and texts you at the alert email and mobile in Service Desk → ⚙ General |
| 9. Service Desk ready | Click **Fix** next to anything marked ⚠ | Checks that texts go out from this number, that Texting (SMS & WhatsApp) and the Service Desk are switched on, that calls reach AI-Prowler, and that Twilio may ring your transfer number (Voice geo permissions). If natural voice is on, step 7 must be done. It never switches the phone assistant on: do that in Service Desk → 📞 Phone after you've used **Try it** |

The wizard also has three tabs:

- **Documents.** Add the papers Twilio may ask for: an IRS EIN letter, a picture of your sign-up form, or a letter from Twilio. AI-Prowler keeps a copy of each. Business registration papers can be sent to Twilio, and any document can be attached to an email. Removing a document only takes it off the list; the file is kept in the wizard's `removed` folder.
- **Correspondence.** Keeps all your messages with Twilio in one place. You can:
  - paste a message Twilio sent you;
  - import an email saved from your mail program (`.eml`), and its attachments become documents;
  - click **Check my inbox for Twilio mail**, which reads mail from twilio.com without marking it read;
  - write to Twilio support, with **✨ Draft it** writing the email from where your setup stands. Nothing is sent until you say yes;
  - save the whole thread, with attachments, to a folder.
- **Ask the AI.** Ask any question about setting up Twilio. Answers come from the wizard's dated guide and where your setup stands, using your Agent API Key. Without a key, you get the guide's own words.

**Practice — no Twilio account** (the box at the top) runs every step against a pretend Twilio:
- nothing is charged, no email is sent, and nothing is saved;
- your real Twilio keys aren't touched;
- the practice account "upgrades" and gets "approved" by itself as you check, so you can see the whole flow.

The practice Account SID and token are shown when you turn practice on.

Your Auth Token never goes into the wizard's own files, a log line, an email or the AI. Anything shaped like a token is shown as `[hidden]`.

Switching Texting or the Service Desk on in step 9 takes effect after AI-Prowler restarts.

**Local numbers (10DLC).** For a local number, step 6 registers you with the carriers:
- It uses the business profile already on your Twilio account if there is one; otherwise it builds one from your details.
- After the business (brand) is submitted, Twilio may email your contact address asking you to confirm the brand. Click the link in that email.
- Brand review takes minutes to a few days. Campaign review often takes 10–15 days. Calls work the whole time.
- Sole proprietors without an EIN, and public companies, register in Twilio Console → Messaging → Regulatory Compliance instead. Step 6 shows ✋ and says so.

**Ask Claude, Muse or Grok.** Every step is also a tool (`twilio_setup`), so you can say "set up my phone number" or "is my texting registration approved yet?":
- The AI follows the same checked steps.
- It reads you the price and waits for your yes before anything that costs money.
- It never asks for your Auth Token. That only goes in the wizard's masked box.
- Say "practice" to try it against the pretend Twilio.
- On AI-Prowler Server, only the owner and managers can use it.

### Inbound Messages — Webhook Architecture

AI-Prowler captures inbound SMS and WhatsApp messages in real time via webhook endpoints registered on the HTTP server:

- `/sms-webhook` — receives inbound SMS from Twilio/SignalWire/Vonage
- `/whatsapp-webhook` — receives inbound WhatsApp from Twilio
- `/consent-signup` — receives website opt-in form submissions (see **SMS Consent Capture** below)

Messages are stored locally in `sms_inbox.json` and isolated per crew member (thread isolation). There is no polling — messages arrive instantly when the webhook fires.

### Outbound Message Footer — Callback Signature & STOP Disclosure

Every message sent via `send_sms` can automatically carry two short lines appended to the end, both configured in Settings → SMS / Text Messaging:

- **Callback signature** — a free-text line (e.g. *"Call/text David back: 480-747-0358"*) so a customer who doesn't recognize the business's SMS number knows how to reach a real person. Leave blank to disable.
- **Include "Reply STOP to opt out"** — checkbox, on by default. Adds the standard opt-out disclosure line that carriers and TCPA generally expect on business texts. Twilio separately auto-blocks future delivery to any number that replies STOP regardless of this setting — the checkbox only controls whether the disclosure *text* itself is included in outbound messages.

### HELP Auto-Reply

Optionally configure a message Claude, Muse, or Grok sends automatically when a customer texts **HELP** — typically your support contact info plus a STOP reminder. Configured in the same SMS settings panel. Leave blank to send no reply, which is the safe default: a blank field means no message goes out pointing customers at the wrong business.

> **Platform limitation:** on Toll-Free US numbers that aren't part of a Twilio Messaging Service, Twilio intercepts HELP at the carrier level and replies with its own canned message before it ever reaches AI-Prowler — this setting has no effect for those numbers, and the message never appears in `check_sms_inbox`. STOP and START are unaffected and always reach AI-Prowler normally regardless of number type. To customize HELP's reply on a Toll-Free number, the number needs to be placed in a Twilio Messaging Service with Advanced Opt-Out enabled — that's a Twilio Console configuration, not an AI-Prowler one.

### SMS Consent Capture — Website Opt-In Widget

Every AI-Prowler install can collect SMS opt-in signups directly from the business's own website — fully decentralized, with no data passing through AI-Prowler LLC's infrastructure. Each business's consent records live only on that business's own AI-Prowler install, the same way inbound SMS already does.

**How it works**

1. AI-Prowler exposes a public `/consent-signup` endpoint alongside the existing SMS webhooks. Find your install's unique URL in Settings → SMS / Text Messaging → **SMS Consent Form Endpoint URL**.
2. Embed a small widget script on your website, pointed at that URL.
3. When a visitor submits the form, their name, phone number, and consent choice are recorded locally in `sms_consent.json` — instantly available to ask Claude, Muse, or Grok about.

**Embedding the form**

The widget script is hosted once at `https://ai-prowler.com/consent-widget.js` and used by every AI-Prowler customer. Two ways to use it:

*Fastest — auto-rendered default form:*
```html
<div data-ai-prowler-consent-widget></div>
<script src="https://ai-prowler.com/consent-widget.js"
data-endpoint="YOUR_CONSENT_FORM_ENDPOINT_URL"></script>
```

*Full control — your own custom-styled form:* build the HTML yourself with fields named `name` and `phone`, and a `consent` checkbox, add `data-ai-prowler-consent-form` to the `<form>` tag, and include the same script tag. The widget only wires up the submit handler over `fetch()` — your styling is untouched.

**Reading the list**

Ask Claude, Muse, or Grok *"who's opted in for SMS?"* or *"show me my consent list"* — calls `list_sms_consents`. Filter to only currently opted-in contacts, or see everyone including people who submitted the form without checking the consent box, useful for a full audit trail.

**Staying in sync with SMS replies**

If someone who signed up on the website later replies **STOP** to a text, AI-Prowler automatically flips their consent record to opted-out — the list stays accurate without manual bookkeeping. Replying **START** or **UNSTOP** restores it, preserving their original signup details (name, signup date, source).

**Deleting a record**

For a CCPA/GDPR-style removal request, ask Claude, Muse, or Grok *"delete the consent record for [phone number]"* — calls `delete_sms_consent`. This permanently erases the record, unlike an opt-out (via STOP) which just marks it inactive while keeping the history.

### Using Claude, Muse, or Grok as Your Twilio Setup Assistant — What to Expect

Claude, Muse, or Grok can walk through the entire Twilio setup and troubleshooting process conversationally, but it's worth knowing the actual division of labor:

- **Claude, Muse, or Grok cannot log into your Twilio Console directly** — there's no browser automation into Twilio's dashboard. You click through the Twilio Console yourself; Claude, Muse, or Grok tells you exactly where to go and what to enter.
- **Claude, Muse, or Grok can fully inspect the AI-Prowler side** — current SMS settings, the server log, whether a webhook request actually arrived, and the contents of the local SMS inbox and consent list — to pinpoint exactly which step is failing rather than guessing.
- **Screenshots close the loop.** If something looks wrong, a screenshot of the relevant Twilio Console page (phone number configuration, messaging logs, etc.) lets Claude, Muse, or Grok review it directly and spot common mistakes — wrong webhook URL, wrong HTTP method, a setting that didn't actually save.
- **Real test texts are the fastest way to verify.** Sending a real text and then asking Claude, Muse, or Grok to check the inbox is more reliable than reasoning about configuration in the abstract — it either shows up or it doesn't.

**The most common setup problems, in order of likelihood:**
1. The webhook URL wasn't actually saved in the Twilio Console (always double-check by re-opening the page after saving).
2. The AI-Prowler server or Cloudflare Tunnel isn't running, so the webhook has nowhere to reach.
3. Account SID / Auth Token typo, or the wrong pair (e.g. an API Key's SID/Secret instead of the account's main Auth Token — signature validation specifically needs the main Auth Token).
4. HELP not being received — check whether the number is a standalone Toll-Free number first (see the platform limitation above) before assuming it's an AI-Prowler configuration issue.

### Recipient Lookup

When you say *"text Mike"*, Claude, Muse, or Grok resolves the recipient by searching:

1. **Registered server users** — names and phone numbers from `users.json` (set in Admin tab)
2. **Job tracker customers** — names and phone numbers from the Customers table (the same list shown in the Jobs PWA App's Sheet tab), columns: Phone, Cell Carrier, SMS Gateway

Partial name matches work. If multiple matches are found, Claude, Muse, or Grok asks for clarification.

### SMS vs WhatsApp — When to Use Which

- **SMS (`send_sms`)** — works for any customer with a cell number. Best for quick status updates, ETA messages, and notifications.
- **WhatsApp (`send_whatsapp`)** — works worldwide without carrier restrictions. Best for international contacts, longer messages, and customers who prefer WhatsApp. Both parties need WhatsApp. Requires Twilio WhatsApp Business API setup.

---

## 12. Quick Links Tab

The Quick Links tab is a one-click launcher for the AI apps that connect to AI-Prowler. A mobile subscription enables MCP HTTPS connections to the Claude.ai, Muse.ai and Grok.com web apps — on phone, tablet, or desktop browser.

- 🌐 **Open Claude.ai** — opens claude.ai in your browser
- 🌐 **Open Muse.ai** — opens muse.ai in your browser
- 🌐 **Open Grok.com** — opens grok.com in your browser
- 🚀 **Launch Claude Desktop** — opens Claude Desktop directly (desktop alternative)
- ⬇ **Install Claude Desktop** — opens claude.ai/download in your browser

### Initial Connection Test

Optional — MCP finds AI-Prowler's tools on its own. To check the connection, click **📋 Copy Command**, paste it into a Claude, Muse, or Grok chat and press Enter: it verifies the MCP link is live and lists all available AI-Prowler tools.

### 🧠 AI Analysis Tasks

**AI Analysis Tasks** are analyses you set up once — a name, what the AI should do, and when — that AI-Prowler then runs for you. Up to **25** tasks.

> **On an AI-Prowler Server (2026-11-02): for the owner and managers.** The server program runs every task itself on the 🔑 Agent API Key (shared monthly budget with the agents) — there's no "Copy for chat" and Auto-run is always on. Tasks made in the server's own window belong to the owner; a manager can make their own from a chat (Claude, Muse or Grok) and only sees and changes their own. **Each task runs signed in as the person it belongs to**, so it sees exactly what that person can see — an owner's task can include HR (HR Admin is server-only, so this is the one place an analysis can cover jobs, invoices, Service Desk *and* HR together). A task's emailed result goes to that person. Staff and field crew can't use AI Analysis Tasks. Reports are saved in the server's own reports folder.

> **No queue (2026-11-01).** Every task has **its own schedule**. The old **Common Business AI Analysis** buttons, the **▶ Show Queue** panel and the **🤖 Autonomous AI Task Queue** panel are gone — they're all one section now. Anything that was still queued when you updated was moved into the tasks themselves the first time the new version started (the old file is kept as `pending_tasks.json.retired`). If the Task Queue was switched on, your scheduled tasks keep running on their own.

#### How a task runs

- **⏱ Auto-run on (the default for scheduled tasks):** AI-Prowler runs the task itself when it's due — **one AI call per task** — on your **Agent API Key** (🔑 Agent API Key at the top of the Small Business tab), the same key the agents use. A typical run costs a few cents. AI-Prowler checks the tasks once a minute while it's running; checking is free.
- **⏱ Auto-run off:** the task is run from a chat. When it's due, ask Claude, Muse or Grok to **"run my due analysis tasks"** (the chat calls `get_pending_analysis_tasks()`), or use the task's **📋 Copy for chat** button and paste it into a chat. Use this with Muse, which has no API key yet.
- **A missed run** (AI-Prowler was closed) runs once when it next starts. Missed runs never pile up — the task then moves to its next time.
- **A run that can't start** (no key saved, budget used up, AI-Prowler's local connection off) isn't counted: the task stays due and AI-Prowler tries again an hour later. The task row shows **"waiting: …"** with the reason.
- **Which AI:** every task runs on the AI whose key is in use (**Use** in 🔑 Agent API Key; Claude runs use the agents' **complex & customer** model). A task's own AI and model count when that AI's key is the one in use.
- **Muse key:** a Muse API key comes from dev.meta.ai → API Keys (Meta Model API, Standard tier — no free tier, billing required). Save it in **🔑 Agent API Key** at the top of the Small Business tab, next to the Claude and Grok keys.
- **An AI on this PC (optional, 2026-12-31):** an open model you run yourself, such as Qwen4, can do the written work. **It's only for very powerful PCs; most people should use an API key.** On a smaller PC it's so slow that everyone using AI-Prowler would be waiting for it, so AI-Prowler doesn't switch it on there. Switch it on in **🏢 Small Business tab → 🔑 Agent API Key → 🖥 An AI on this PC**:
  1. Look beside **⬇ Download Qwen4**: ✔ means this PC can run it, ✖ says why it can't. Then press the button and say yes. It gets Qwen4 (32 GB) and llama.cpp, the program that runs it (about 1 GB). You can pause it and keep working. It needs Windows 11, an NVIDIA card with 32 GB of its own memory (a GeForce RTX 5090 in a desktop PC, for example), 64 GB of memory (RAM) and 38 GB of free disk space.
  2. Tick **Use an AI on this PC**. AI-Prowler starts Qwen4, tests it and switches it on. The first start can take several minutes. The test also measures its speed: if a test question takes longer than 8 seconds, it isn't switched on.
     - **Use it anyway:** tick this to experiment with free open source models on a PC that doesn't pass these checks. It then needs only an NVIDIA card with 8 GB and 24 GB of memory. Expect it to be very slow and to make more mistakes, and don't use it for work with customers. Unticking it switches the AI on this PC off; tick the switch to test it again.
     - **Test run...:** see for yourself how good and how fast a model is. It gives the model 11 made-up jobs, the kind AI-Prowler's agents do: spot an emergency, offer booking times, find a mistake in an estimate, check the electrical code, add up invoices and more. Then a window shows what it got right, what went wrong and how long each job took, next to your earlier runs, so you can compare models. It works with any model you host: type the **Address** of its program, pick it from the **Model** list and press the button. The switch can stay off. It takes a minute or two on a fast PC and 20 minutes or more on a slow one. Nothing real is changed, and no API key is used. **Results** opens the last run again. AI-Prowler also offers a test run when you tick **Use it anyway**.
  3. After 30 minutes without work, Qwen4 gives its memory back; opening Lexi or asking the next question loads it again. Unticking the switch stops it. **Remove...** deletes the download.
  - **Thinking first:** the agents and AI tasks always let Qwen4 think before it answers. It takes about twice as long and makes fewer mistakes with amounts. Lexi, the website chat and the phone assistant answer without it, because someone is waiting.
  - **Lexi with Qwen4:** the first question after a pause is the slowest, because Qwen4 must load and read who Lexi is. It starts on that when you open her. "How do I..." questions are answered straight from the walk-throughs, without waiting for Qwen4. Lexi keeps her own voice and her moving face.
  - **Her own voice, or faster answers:** with Qwen4 and Lexi's own voice both on this PC, choose next to **Lexi with Qwen4**. **Her own voice** is the normal choice. **Faster answers** gives her voice's room on the graphics card (about 4 GB) to Qwen4, and Lexi speaks with your device's voice while Qwen4 is switched on. Qwen4 starts again with your choice when it's free, which takes about half a minute.
  - **Your own LM Studio or Ollama:** start it, type its **Address** (LM Studio `http://127.0.0.1:1234/v1`, Ollama `http://127.0.0.1:11434/v1`), press **Test**, then tick the switch. Only this PC or your own network is allowed. It has to pass the same speed test. AI-Prowler doesn't start or stop your own program.
  - **What it does:** the agents' written work, Lexi and AI Analysis Tasks. It costs nothing per use and nothing it reads leaves your PC or network.
  - **What still uses your API key:** everything that looks at pictures (plan takeoffs, plan pages, photos), web searches, and the Estimator's Inspector: checking building codes is harder, and in our test Qwen4 missed things Claude found. Without a key, pictures and web searches don't run, and Qwen4 does the Inspector's checks.
  - **For estimating, an API key model is highly recommended.** AI-Prowler says so when you switch on an AI on this PC. If no Claude, Grok or Muse key is in use, it warns you: in a message when you switch it on, under the switch, in the 🏗 Estimator tab, and on each estimate. Without a key, AI can't measure from plans or photos, and the AI on this PC does the Inspector's code checks, where it can miss things. The warnings go away when you save a key and tick **Use**.
  - **If the model's program isn't running,** the work waits and says so. It never switches to your paid key by itself. Untick the box to go back to the key.
  - It doesn't change Claude, Grok or Muse in your chat app.
- **One budget.** Every run's cost is recorded on the task (**Last: ✅ Nov 1 9:00 AM · $0.0123**), counts in the agents' **Monthly budget** and shows in **📊 Cost analysis…** as "Task Queue". A run doesn't start when the budget is used up, and a single run stops at $1.00.
- **Tools:** the AI uses AI-Prowler's own tools over this PC's local connection (`localhost:8000`, with this install's Bearer Token — **Settings → Remote Access** must be set up). It's never offered tools that write files, run scripts or change tasks. Runs may search the web (about 1¢ a search on Claude, ½¢ on Grok, ¼¢ on Muse).

#### The Automatic runs bar

| Control | What it does |
|---|---|
| **🟢 Automatic runs ON / ⏸ PAUSED** | Pauses or resumes every auto-run task at once. The status line shows how many tasks run on their own and which is next, or **"but nothing can run yet: …"** when something is missing. |
| **Default AI** | Claude, Grok or Muse — the AI tasks use unless they pick their own. The line under it says whether that key is saved and which model runs. |
| **Text me when a run finishes** | Optional SMS/WhatsApp summary after each run. |
| **May search the web** | Untick to turn web search off. |
| **📄 Run log / 🗑 Clear log** | **Run log** shows the newest 300 lines: each task run's start, tool calls, cost and result — plus a line for every AI-Prowler tool any of your apps used (Claude Desktop, the phone, the Jobs app). It looks after its own size: past 512 KB it starts a new file and keeps the 2 before it, so it never takes more than about 1.5 MB. **Clear log** asks first, then empties it and its 2 older files; your tasks, schedules and results aren't changed. |

**Coming from the CLI version:** the old Task Queue keys, Claude CLI token and wrapper files are removed automatically — save your key in **🔑 Agent API Key**. If Windows needs admin rights to remove the old **AI-Prowler-QueueRunner** task, a one-time **Remove old Windows task** button appears (it does nothing any more either way).

#### Starting from a common business analysis

The four starter buttons — **📊 Analyze My Business**, **💡 Weekly Business Advisor**, **⚠️ Find Problems**, **📈 Growth Opportunities** — open the task editor already filled in with that analysis. Pick a schedule (or leave it a one-off), change anything you like and **Save**. Nothing runs until you save.

> **🔌 QuickBooks:** with the QuickBooks Online connector connected, these analyses use QuickBooks as the main financial source (P&L, margins, AR/AP aging, cash flow) when run from a chat; otherwise they use the job tracker.

**Importing from QuickBooks into the job tracker.** With the QuickBooks connector connected in Claude.ai, you can also ask Claude, Muse, or Grok to pull data from QuickBooks into the Jobs database — for example *"Import new customers from QuickBooks"* or *"Import QuickBooks payments and update job payment statuses."* Customers are matched by phone, then name + email; invoices link to jobs by customer + date; payments update invoice and job status. Claude, Muse, or Grok always previews counts and matches before writing anything.

#### The task editor (+ New Task / ✎ Edit)

| Field | Description |
|---|---|
| **Name** | Short label shown on the task row. |
| **What should the AI do?** | The full instructions — be as specific as you like. |
| **Scope** | Tick indexed folders to focus on; leave all unticked to search everything. |
| **Schedule / Starting** | Manual only (a one-off) / Daily / Weekly / Every 2 weeks / Monthly, and the first date (`YYYY-MM-DD`). |
| **Time of day / Day** (weekly, every 2 weeks, monthly) | When it runs (24-hour `HH:MM`, default 09:00) and, optionally, which weekday — e.g. *every Monday at 08:00*. |
| **Start time / End time / Times per day** (daily) | 1 = once a day at Start time; more spreads the runs evenly from Start to End (max 24 — 24× from 00:00 to 23:00 is hourly). A live **"Runs at: …"** line shows the result. More runs cost more. |
| **⏱ Auto-run** | AI-Prowler runs it when due on the Agent API Key. Off = a chat runs it. |
| **AI / Model** | Default AI, or Claude / Grok / Muse with an optional model just for this task. |
| **Output** | 💡 Learnings, 📄 Word document (.docx), ✉️ Email — at least one. |
| **Report folder** | Where `.docx` reports go (default `~/Documents/AI-Prowler_tasks_reports`). |

**Save** saves it; **Save & ▶ Run now** saves and runs it once right away.

#### Task rows

Each task shows its schedule (e.g. *Weekly · Mon · 08:00 · Default AI*), when it's due, its last run with the cost, and:

- **⏱ Auto-run** — tick to let AI-Prowler run it on its schedule.
- **▶ Run now** — runs it once now on the Agent API Key and shows the result and its cost. With no key saved it offers to copy it for a chat instead. A Run now of a task that isn't due keeps its schedule.
- **📋 Copy for chat** — copies a prompt that runs this task in Claude, Muse or Grok and records it (`complete_analysis_task`).
- **✎ Edit** / **🗑** delete.

Tasks a chat creates or changes (`create_analysis_task`, `update_analysis_task`) show up here by themselves within a few seconds.

#### From a chat or the phone

- `create_analysis_task` / `update_analysis_task` take the same fields, including `auto_run`, `run_time`, `ai_provider` and `ai_model`.
- `list_analysis_tasks` lists every task; `get_pending_analysis_tasks` lists what **a chat** should run now (due tasks with Auto-run off, or ones asked to run from a chat); `complete_analysis_task(task_id, summary)` records a chat run and moves the task to its next time.
- `queue_single_task(task_id)` (name kept for older apps) asks AI-Prowler to run one task now. The Remote App's **▶ Run now** button does the same, and its **⏱ Up next** card shows what's due or about to run.

#### Scheduling details

- **Anchor-based:** the next time is worked out from the schedule, not from when it last ran — a Monday task stays on Mondays.
- **Schedules:** Manual only, Daily (up to 24 runs between a start and end time), Weekly, Every 2 weeks, Monthly; weekly/every-2-weeks/monthly can be pinned to a weekday and have a time of day.
- Tasks live in `~/.ai-prowler/custom_analysis_tasks.json`; each keeps `next_due`, `auto_run`, `run_time`, `ai_provider`, `ai_model` and its last run (`last_run_at`, `last_status`, `last_summary`, `last_cost_usd`).

#### Custom Task Prompt Example

> Review all customers in my job tracker. Identify: (1) customers with no jobs in the last 60 days, (2) customers with 3 or more completed jobs this quarter, (3) any unpaid invoices over 30 days old. Call `read_job_spreadsheet()` for the Jobs_Schedule and Invoices sheets. Record each finding as a learning with category `client_preference` or `problem_flag` as appropriate.

> **AI Route Optimizer task retired (2026-10-22).** Route planning is done from the Jobs app with **📋 Copy AI Route** (Section 25); the old route task was removed automatically.

---

### ⏰ Proactive Alerts

**Proactive Alerts** is a background scheduler built into AI-Prowler that pushes email alerts to you automatically — no Claude, Muse, or Grok session needed, zero API cost. It runs as a daemon thread inside the AI-Prowler process and checks every 60 seconds whether any job is due.

> **Personal and Server (2026-11-02).** On an AI-Prowler Server they run inside the server program and can go to managers and crew too — see **On an AI-Prowler Server** below.

#### How it works

1. In the Links & Analysis tab, click an alert's **○ OFF** to turn it **● ON** — it saves at once and the alerts start by themselves
2. Pick its **Time** (a time of day, or Every N hours) and **Days** — each choice saves the moment you pick it (`~/.ai-prowler/scheduler_config.json`)
3. At the set time AI-Prowler runs the alert directly (its own Python functions — no AI, no API cost), formats the results as an HTML email, and sends it via Settings → Email Configuration

The status line top-right shows **● Running** (green), or a grey **○ Off** when no alert is turned on.

#### Available Jobs

| Job | Default Time | Default Days | Sends | Silent if? |
|---|---|---|---|---|
| ☀️ **Morning Briefing** | 07:00 | Weekdays | Today's jobs (start time, town, ⚠️ rain flag when rain is forecast for *today* in that town), overdue invoices, bookings waiting for approval, overdue and new Service Desk tickets, quotes 14+ days old with no answer, unread customer texts, mileage, due analysis tasks | Never (always sends) |
| ⚠️ **Overdue Invoice Alert** | 08:00 | Daily | AR aging buckets 31–60, 61–90, 90+ days | Nothing overdue |
| 🧠 **Due Analysis Tasks** | 08:05 | Daily | Tasks due that a chat should run (Auto-run tasks run themselves and aren't listed) | No tasks due |
| 💬 **SMS Reply Monitor** | every_2h | Daily | Customer text conversations with unread replies — emails only when a new one comes in | Nothing unread, nothing new, or texting is off |
| 🎫 **Service Desk & Bookings** | every_2h | Daily | Overdue tickets, new tickets nobody has picked up, website bookings waiting for your approval — emails only when the list changed | Nothing to report, nothing new, or Service Desk is off |
| 🌤️ **Weekly Weather Watch** | 19:00 | Sunday | 7-day forecast for your home address, plus the jobs booked on each rain-risk day so you can move them | No home address set, or the weather lookup failed |
| 🌙 **End of Day Summary** | 18:00 | Daily | Today's jobs completed vs still open, jobs worked today with no time logged, tomorrow's schedule | Jobs app is off |
| 🚗 **Mileage Reminders** | 19:00 | Daily | Mileage gaps to fix, weekly review, crew reimbursements, odometer readings | Nothing to do |
| 💸 **Work Done, Not Invoiced** | 08:15 | Weekdays | Completed jobs (last 60 days) with no invoice — with the hours logged and the quoted amount | Everything invoiced |
| 📊 **Weekly Scorecard** | 07:30 | Monday | Last week vs the week before: invoiced, collected, jobs completed vs scheduled, crew hours logged vs on invoiced jobs, quote win rate (30 days), tickets opened/closed and average first response | Jobs app off |
| 📨 **Customer Appointment Reminders** | 15:00 | Daily | Emails (✉) and/or texts (📱) each customer booked for tomorrow (date, time window, address, your phone/email to reschedule) — once per job; never texts anyone who replied STOP; you get the list, plus anyone who couldn't be reached to call. **Writes to customers — off until you turn it on** | Nobody booked tomorrow |
| 📝 **Quote Follow-up** *(server)* | 08:30 | Weekdays | Quotes sent 14+ days ago with no answer, each mentioned at most once a week — to the owner, or to whoever wrote each quote | No old quotes |
| 🧰 **Crew "My Day"** *(server)* | 06:30 | Weekdays | Each person gets only their own jobs today: times, addresses with map links, job notes, rain flags | Nobody has jobs today |

All of these read the job database directly — **no AI, no API cost**. On a personal install, SMS Reply Monitor and Due Analysis Tasks are also offered; on a server they aren't (texts are read per person in the Jobs app, and a server runs every analysis task itself).

Each alert only reports on apps you have switched on (Settings → MCP Tool Configuration): the Jobs app, Service Desk, and texting. HR isn't covered by Proactive Alerts — the HR app runs on the AI-Prowler Server and has its own scheduled reminders there. The two every-2-hours alerts remember what they last emailed (in `~/.ai-prowler/scheduler_alert_state.json`), so you get one email per change instead of the same list six times a day.

#### On an AI-Prowler Server

- **Runs inside the server program.** The alerts (and AI Analysis Tasks) run in the AI-Prowler Server program itself, so they work with nobody signed in. The server's desktop window shows and saves the settings — it never runs a second copy.
- **Owner only, unless you say otherwise.** Every alert goes to the owner by default (the email on the owner's user in the Admin tab, or Settings → Email Configuration if the owner has none). Each alert has a **Sends to** choice:

| Sends to | Who gets it |
|---|---|
| **Owner only** | The owner (the default for every alert) |
| **Owner + managers** | The owner and each manager |
| **Everyone (their own part)** | Everyone on the server with an email address |
| **Whoever wrote each quote** | Quote Follow-up only — each person gets the quotes they wrote |
| **Each crew member (own jobs)** | Crew "My Day" only |
| **Customers (summary to owner)** | Appointment Reminders only |

- **Everyone gets only what they can already see in the apps.** Each person's email is built *as that person*, with the same rules the Jobs app uses:

| Role | Gets |
|---|---|
| **Owner, managers** | Everything — including invoices, quotes, billing, the scorecard, mileage and an "HR: N items due" line (the HR reminder emails themselves still come from HR's own scheduler, so nothing is sent twice) |
| **Staff** | Every crew's jobs, rain flags and the Service Desk — no money |
| **Field crew** | **Only their own jobs** (where their name is in the job's Crew / Technician) — nothing else. No jobs that day → no email. |

  Money alerts (Overdue Invoices, Work Done Not Invoiced, Weekly Scorecard, Mileage) can only be set to Owner or Owner + managers.
- **Weather** on a server uses each job's own town (a server has no single home address).

#### Email and Text (📱 SMS) for each alert

Every alert row has two tick boxes: **✉ Email** (on by default) and **📱 Text** (off by default). Tick either or both — an alert can go by email, by text, or both. This works on a personal install and on a server.

- **Texting must be set up first:** turn on SMS in **Settings → MCP Tool Configuration** and set up an SMS provider. Until then the panel shows a warning and 📱 Text is skipped (email still goes).
- **A text is short:** the alert's title plus its first few lines, up to two text messages long (320 characters). The full detail stays in the email. The usual "Reply STOP to opt out" line is added automatically.
- **Where the numbers come from:**

| Who | Personal install | AI-Prowler Server |
|---|---|---|
| **You / the owner** | The **📱 Texts go to** number at the top of Proactive Alerts | Each owner's **cell phone** in the Admin tab (the 📱 Texts go to number is used for an owner with none) |
| **Managers, staff, crew** | — | Each person's **cell phone** in the Admin tab |
| **Customers** (Appointment Reminders) | The customer's phone in the **Customers** list | The customer's phone in the **Customers** list |

- **Customers who texted STOP are never texted** — the same opt-out list the Jobs agent uses. Your summary lists anyone who couldn't be reached (no email/phone on file, or opted out) so you can call them.
- With **✉ Email** off and **📱 Text** on, a person with no email on file can still get the alert by text.

#### Choosing a Time

Each alert's **Time** is a dropdown — pick one of:

- **A time of day**, every half hour from 12:00 AM to 11:30 PM (e.g. *7:00 AM*, *6:30 PM*). The alert runs once that day.
- **Every hour / Every 2, 3, 4, 6, 8 or 12 hours.** The alert repeats through the day, **between 8:00 AM and 8:00 PM only** — never overnight.

Your choice saves the moment you pick it. (Behind the scenes it's stored in `scheduler_config.json` as `07:00` or `every_2h`; a time typed by hand in an older version, such as `07:15`, is kept and shows up as its own choice.)

The SMS Reply Monitor and Service Desk & Bookings default to **Every 2 hours** — they check repeatedly through the day rather than at one fixed time.

#### Days Options

`daily` · `weekdays` · `weekends` · `monday` · `tuesday` · `wednesday` · `thursday` · `friday` · `saturday` · `sunday`

#### Controls

| Button | What it does |
|---|---|
| **▶ Now** | Triggers that specific job immediately — useful for testing. Sends the email if there is something to report; shows a status message if the job has nothing to report (e.g. Overdue Invoice Alert when nothing is overdue). |
| **💾 Save Config** | Saves all settings to `~/.ai-prowler/scheduler_config.json` and starts/stops the engine based on the Enable checkbox |
| **▶/■ Start/Stop** | Toggles the background scheduler thread on or off without changing config |
| **📋 View Log** | Opens a scrollable log window showing the last 200 lines of scheduler activity — what ran, what was sent, any errors |

#### Configuration file

`~/.ai-prowler/scheduler_config.json` — edit directly or use the GUI:

```json
{
"enabled":  true,
"email_to": "david.vavro1@gmail.com",
"location": "New Smyrna Beach, Florida",
"name":     "David",
"jobs": {
"morning_briefing":      {"enabled": true,  "time": "07:00",    "days": "weekdays"},
"overdue_invoice_alert": {"enabled": true,  "time": "08:00",    "days": "daily"},
"due_analysis_tasks":    {"enabled": true,  "time": "08:05",    "days": "daily"},
"sms_reply_monitor":     {"enabled": false, "time": "every_2h", "days": "daily"},
"weather_watch":         {"enabled": true,  "time": "19:00",    "days": "sunday"},
"end_of_day_summary":    {"enabled": false, "time": "18:00",    "days": "daily"}
}
}
```

#### Log file

`~/.ai-prowler/scheduler_log.txt` — capped at 500 lines, auto-rotating. Each entry shows timestamp, job name, and result (sent / nothing to report / error). Viewable from the **📋 View Log** button.

#### Required files

`scheduler_jobs.py` and `scheduler_engine.py` must be in the AI-Prowler install directory. If they are missing, the Proactive Alerts section shows a warning label instead of the job list.

---.

---


## 13. Settings & Configuration

### Remote Access Tab

- **Bearer Token** — the password used to authenticate MCP connections from Claude.ai. Enter any string — make it strong (e.g. `MySecret123!`). Click **Save Token**.
- **Port** — HTTP server port (default 8000).
- **HTTP Server controls** — ▶ Start HTTP Server / ■ Stop HTTP Server / 🔨 Force Kill Port.
- **Status lights** — Internet ● and Subscription ●

**Personal mode — Mobile Access Subscription panel:**
- **🛒 Subscribe — Personal / Business** — opens Stripe checkout in browser; activation code arrives by email
- **Activation code field** — paste `APRO-XXXXXX-XXXXXX-XXXXXX` from your email
- **⚡ Configure Mobile Access** — one click fetches tunnel credentials, installs cloudflared service, starts tunnel, auto-fills all fields
- **Manage Subscription →** — opens Stripe customer portal to cancel, change payment, or adjust seats
- **📖 Connect Claude.ai (auto)** — copies MCP URL to clipboard and opens Claude.ai Add Custom Connector dialog directly; turns red after activation to prompt user
- **📋 Manual Instructions** — fallback step-by-step guide

**Server mode — Business Subscription & Server Setup panel:**
- **🛒 Subscribe — Business** — opens Stripe Business checkout; you receive N+1 emails (server code + N per-seat personal codes to forward)
- **Activation code field** — paste the server `APRO-XXXXXX-XXXXXX-XXXXXX` from your server activation email
- **⚡ Auto-Configure Server** — fetches tunnel credentials, installs cloudflared, auto-fills Parent License Key, domain, and tunnel token
- **Manage Subscription →** — opens Stripe customer portal

**Server mode — Server Connection Test panel:**
- **Connector URL** — the public MCP URL employees paste into Claude.ai (e.g. `https://mycompany.ai-prowler.com/mcp`); auto-updates from tunnel domain; **📋 Copy** button
- **🌐 Test Server Connection** — hits the public URL over the internet and turns the LED green when reachable; success dialog shows the URL with Claude Team and Claude Pro connector instructions

**Shared (both modes):**
- **Mobile Activation** — shown in personal/home mode only (hidden in server mode):
- **Check Activation** — checks if this machine is the active install
- **Transfer to This Machine** — use when replacing your computer
- *(Forgot token? In personal mode just retype it in the Bearer Token field above and click Save Token)*
- **One-Time Activation panel** — shows Public hostname and Claude.ai MCP URL (read-only, assembled automatically from tunnel domain)
- **Tunnel controls** — **Activate Tunnel Service** / **Uninstall Service** / **Start Tunnel** / **Stop Tunnel**
- **Keep It Running panel** — LED status indicators + **⚡ Apply Power Settings Now** + **📋 Power Settings Guide**

### Database Section (Settings Tab)

| Button | What it clears | Keeps tracked dirs? | Keeps learnings? |
|---|---|---|---|
| View Statistics | (display only) | — | — |
| Clear Database only | All document collections + file-tracking timestamps + email index | ✅ Yes | ✅ Yes |
| Clear Database + Database list | Everything above + tracked-directories list | ❌ No | ✅ Yes |

Learnings are **always preserved**. The `ai_prowler_learnings` ChromaDB collection is never touched by either clear button.

- **🟢 Index healthy / 🔴 Corruption detected** — Checks the ChromaDB index with `PRAGMA quick_check`. Green = healthy, red = corrupted. Clicking red asks for confirmation, then clears and reindexes. Auto-checks when you open the Settings tab and after every reindex.

### Smart Scan Config Tab

- Supported / Skipped extension lists — control which file types are indexed
- Exclude folder patterns — skip specific directories during indexing

### Admin Tab (Business Server Mode Only)

See Section 9 for full details. Appears only when `edition = business` AND `mode = server`.

### SMS Configuration (Settings Tab)

In server mode, SMS is configured in the GUI rather than via Claude, Muse, or Grok:

1. Open Settings → **📱 SMS Configuration**
2. Select your SMS provider (Twilio, SignalWire, or Vonage)
3. Enter Account SID / API Key, Auth Token, and From Number
4. For WhatsApp: enter your WhatsApp-enabled Twilio number
5. Click **💾 Save** and then **📱 Test SMS** to send a test message

---

## 14. Supported File Types

AI-Prowler indexes 65+ file formats by default.

### Supported Extensions (indexed by default)

| Extension(s) | Category | Extractor | Notes |
|---|---|---|---|
| `.txt`, `.md`, `.rst` | Plain text / Markup | Built-in text reader | Markdown/RST syntax stripped |
| `.pdf` | Document | pdfplumber + Tesseract OCR | Text layer first; OCR if no text layer |
| `.docx` | Word (modern) | python-docx | Body paragraphs and table cells |
| `.xlsx` | Excel (modern) | openpyxl | Column: Value per-row format |
| `.xls` | Excel (legacy) | xlrd | Same Column: Value format |
| `.pptx` | PowerPoint | python-pptx | Per-slide labelled sections |
| `.odt`, `.ods`, `.odp` | OpenDocument | odfpy | All paragraph text in reading order |
| `.rtf` | Rich Text Format | striprtf | RTF codes stripped |
| `.html`, `.htm` | Web | beautifulsoup4 | All tags stripped |
| `.csv`, `.tsv` | Tabular data | csv module | Column: Value per-row format |
| `.py`, `.js`, `.ts`, `.go`, `.rs`, etc. | Code | Plain text (single security-scan chunk) | Source code is searchable; indexed as one chunk per file |
| `.json`, `.yaml`, `.toml`, `.ini`, `.cfg` | Config / Data | Plain text | Config files |
| `.jpg`, `.jpeg`, `.png`, `.tif`, `.tiff`, `.bmp`, `.webp` | Images | Tesseract OCR | OCR extracts embedded text |
| `.eml` | Email (single) | email / extract-msg | Headers, sender, recipient, subject, body |
| `.mbox` | Email (archive) | mailbox | Multiple messages, incrementally indexed |
| `.msg` | Outlook email | extract-msg | Outlook format |
| `.sh`, `.bat`, `.ps1` | Scripts | Plain text | Shell scripts |

### Skipped Extensions (never indexed by default)

| Extension(s) | Category | Reason |
|---|---|---|
| `.doc`, `.ppt`, `.xls` (OLE) | Legacy Office binary | OLE binary — convert to .docx/.pptx first |
| `.exe`, `.dll`, `.so` | Executables | Binary — no readable text content |
| `.zip`, `.gz`, `.tar`, `.7z` | Archives | Compressed — extract first |
| `.mp3`, `.mp4`, `.avi`, `.mov` | Audio / Video | No text content extractable |
| `.sqlite`, `.db` | Database files | Binary containers — use SQL exports instead |

---

## 15. OCR — Scanned Documents & Images

AI-Prowler automatically applies OCR to scanned PDFs and standalone image files (`.jpg`, `.jpeg`, `.png`, `.tif`, `.tiff`, `.bmp`, `.webp`, `.heic`, `.heif`).

### How It Works

1. `pdfplumber` attempts to extract the text layer from PDFs
2. If fewer than 150 characters are found (image-only / scanned document), each page is rendered to a 300 DPI image via `pypdfium2` — no Poppler install needed
3. `pytesseract` (Tesseract 5.4) extracts text from each page image using `lang='eng+spa'`
4. The extracted text is chunked and indexed into ChromaDB normally
5. Standalone image files (`.jpg`, `.png`, `.heic`, etc.) go directly to step 3

### OCR Debug Tools

In Settings, use the **OCR Debug** button to test OCR on a specific file and see the extracted text before indexing.

---

## 15a. Bilingual Language Support (English + Spanish)

AI-Prowler has built-in bilingual support for English and Spanish documents throughout the entire indexing and search pipeline — from OCR character recognition through to semantic search. No configuration is required.

### OCR Language: `eng+spa`

Both OCR functions in AI-Prowler use Tesseract's combined English + Spanish language pack:

```python
pytesseract.image_to_string(image, lang='eng+spa')
```

This means Tesseract simultaneously uses:
- The full **Spanish character set** — `ñ Ñ á é í ó ú ü Á É Í Ó Ú ¿ ¡` — recognized correctly
- **Both English and Spanish dictionaries** for spell-correction during recognition
- Bilingual layout analysis so mixed-language documents (e.g. English headers, Spanish body) are processed in a single pass

A document scanned or photographed in Spanish will have all its characters correctly recognized without any configuration change.

### Embedding Model: Multilingual Semantic Search

After OCR, text is embedded into ChromaDB using `all-MiniLM-L6-v2` (sentence-transformers). This model was trained on multilingual parallel corpora — pairs of sentences with the same meaning in different languages were mapped to nearby points in the same vector space.

**The practical result:** you can search in English and find Spanish documents about the same topic, and vice versa.

| You ask (English) | Finds (Spanish document) | Why it works |
|---|---|---|
| *"overdue invoices"* | *"facturas vencidas"* | Same semantic meaning → similar vectors |
| *"window cleaning job"* | *"trabajo de limpieza de ventanas"* | Multilingual embedding space |
| *"customer address"* | *"dirección del cliente"* | Concepts are language-agnostic in the vector |

### Full End-to-End Flow: English Query → Spanish Documents

```
You ask Claude, Muse, or Grok (in English):
"Find all overdue invoices from last month"
↓
Claude, Muse, or Grok calls search_documents()
↓
all-MiniLM-L6-v2 encodes your query as a 384-dim semantic vector
↓
ChromaDB computes cosine similarity against ALL indexed chunks
— English chunks
— Spanish chunks            ← same similarity calculation
— Mixed-language chunks
↓
Top results returned (may include Spanish text)
↓
Claude, Muse, or Grok reads Spanish text natively, synthesizes into English answer:
"I found 3 overdue invoices. Torres owes $450 (45 days overdue),
Ramirez owes $280 (32 days overdue)..."
```

### What Is and Isn't Translated

**Nothing is translated.** Spanish text is stored in ChromaDB exactly as extracted from the document. Claude, Muse, or Grok reads it directly — Claude, Muse, or Grok is natively multilingual and reads Spanish fluently. AI-Prowler never calls a translation API.

| Stage | What happens to Spanish text |
|---|---|
| OCR (scanned PDF or image) | Tesseract recognizes Spanish characters with `eng+spa` |
| Text PDF (has text layer) | pdfplumber extracts UTF-8 text — Spanish preserved exactly |
| Word / Excel / etc. | python-docx / openpyxl extract Unicode — Spanish preserved |
| ChromaDB storage | Raw Spanish text stored as-is |
| Embedding | Encoded into multilingual semantic vector — no translation |
| Claude, Muse, or Grok response | Claude, Muse, or Grok reads Spanish natively, responds in the language you asked in |

### Best Practices for Bilingual Document Collections

- **Mixed collections work automatically** — a folder with English invoices and Spanish contracts can be indexed together and searched in either language
- **For exact Spanish term lookup** — use `grep_documents()` with the exact Spanish term rather than semantic search (e.g. searching for a specific clause *"número de identificación fiscal"*)
- **For conceptual cross-language search** — `search_documents()` works well (English query finds Spanish documents about the same topic)
- **Customer names and proper nouns** — indexed and searchable regardless of language
- **Tesseract language pack requirement** — `spa.traineddata` must be installed alongside `eng.traineddata`. The AI-Prowler installer uses the UB-Mannheim Tesseract build which includes both by default. If you installed Tesseract manually and Spanish OCR isn't working, download `spa.traineddata` from the Tesseract GitHub and place it in your `tessdata/` folder

### Adding More Languages (Advanced)

The Tesseract `lang=` parameter accepts any combination of installed language packs separated by `+`. If you need to index documents in French, German, Portuguese, or other languages, update the two OCR calls in `rag_preprocessor.py`:

```python
# Current (English + Spanish)
pytesseract.image_to_string(image, lang='eng+spa')

# Example: add French and Portuguese
pytesseract.image_to_string(image, lang='eng+spa+fra+por')
```

Download the corresponding `.traineddata` files from the [Tesseract GitHub tessdata repository](https://github.com/tesseract-ocr/tessdata) and place them in your Tesseract `tessdata/` folder. The embedding model `all-MiniLM-L6-v2` supports 100+ languages for semantic search — no embedding model change is needed.

---

## 16. Email Indexing

Claude, Muse, or Grok has built-in connector tools for Gmail and Microsoft that allow active search — it is recommended to add those connectors instead of using AI-Prowler to index email files. However, AI-Prowler does support indexing of exported email database files:

| Provider | Format | Export Method |
|---|---|---|
| Gmail | .mbox | Google Takeout |
| Apple Mail / iCloud | .mbox | File → Export Mailbox |
| Thunderbird | .mbox | Direct from profile folder |
| Yahoo Mail | Via Thunderbird IMAP | Set up IMAP in Thunderbird first |
| Outlook / Exchange | .eml, .msg | Drag-and-drop or MailStore export |

AI-Prowler uses `Message-ID` headers for deduplication. On re-import, only new emails are indexed.

---

## 17. Scheduling & Automation

### File Watchdog (Real-Time Auto-Indexing)

The File Watchdog runs continuously in the background while AI-Prowler is open — a monitor on every tracked directory that detects new or changed files and indexes them automatically, typically within 3-5 seconds, with no button click needed. It's what makes a newly-saved document searchable almost immediately.

It also keeps the index from holding things that are gone (2026-12-20):

- **Deleted files and folders** — their pieces are removed from the index, so search no longer returns them.
- **Renamed or moved files** — the old name's pieces are removed and the new name is indexed, so a file is never found twice. (An editor that saves by replacing the file is re-indexed, not removed.)
- **Only tracked paths are indexed.** When you track a single file, the watchdog watches its folder but indexes only that file — other files dropped next to it are left alone.

On a Business Server install, the watchdog routes each file into its correct scoped collection using the same rules described in **Section 4 → Server-Mode Collection Routing** — a file that doesn't safely match a rule is skipped, not guessed into the wrong place.

**Log:** `~/AI-Prowler/logs/file_watchdog.log` — the watchdog's full activity log (every file it processes, not just skips). Skipped files are also written to the shared `index_scope_skips.log` described in Section 4, so you don't need to check two different logs to find a scope problem — only the watchdog's own log if you want the fuller picture of everything it's done.

### Windows Task Scheduler Integration

Set up automatic index updates from **Settings → Schedule**:

1. Choose update frequency (daily, specific days, custom)
2. Set the time (default: 2:00 AM)
3. Click **Create Schedule**

This generates `rag_auto_update.bat` and registers it with Windows Task Scheduler — it runs even when AI-Prowler itself is closed, re-scanning every tracked directory for new, changed, and deleted files the same way **Update All** does.

**Log:** `~/AI-Prowler/.rag_update.log` — the full output of every scheduled run, including any collection-routing skip warnings (Business Server only — see Section 4). Since Task Scheduler runs this with no visible window, this log file is the only way to review what a scheduled run actually did.

If you change your tracked directories after setting up the schedule, re-visit **Settings → Schedule** and click **Create Schedule** again to regenerate the script with the current list.

### Cloudflare Tunnel as Windows Service

For always-on remote access, activate the Named Tunnel as a Windows service via **Settings → Remote Access → Activate Tunnel Service**. The tunnel starts automatically at boot.

### Proactive Alerts (Background Email Scheduler)

Proactive Alerts sends scheduled email briefings and alerts without needing an active Claude, Muse, or Grok session — a background daemon thread inside the AI-Prowler desktop process ticks every 60 seconds and fires any job whose configured time/day has arrived. Configured from the Links & Analysis tab.

**Eight built-in jobs:** Morning Briefing, Overdue Invoice Alert, Due Analysis Tasks, SMS Reply Monitor, Service Desk & Bookings, Weather Watch, End-of-Day Summary, Mileage Reminders. Each has its own ON/OFF toggle, a Time dropdown (a time of day, or Every 1–12 hours between 8 AM and 8 PM), and a days selector (daily / weekdays / weekends / a specific day).

**Recipient and location come from Settings, not this panel.** This panel shows two read-only lines — "📧 Sends to: ..." and "📍 Weather location: ..." — confirming what will actually be used, but neither is editable here. There is exactly one place to change each:

- **Recipient:** set the default recipient in **Settings → Email Configuration** — the same SMTP setup used for every other emailing feature in AI-Prowler.
- **Location:** set your home address (Street/City/State/ZIP) in **Settings → Owner Name → Home Address**. If you've never set one, the panel shows "(not set — ...)" instead of guessing a town.

**Per-job weather:** Morning Briefing looks up weather for **each job's own City/State** (read directly from the Jobs_Schedule table — the same data shown in the Jobs PWA App), since a real day's jobs are often scattered across several towns — rather than one fixed location for the whole day. Weather is fetched once per unique town among the day's jobs, not once per job, so having five jobs in the same town doesn't trigger five lookups. A job with no rain risk shows plainly; a job whose town has rain forecast for **today** gets a **⚠️ Rain risk** flag right next to it (rain later in the week doesn't flag today's job). Your Settings home address is only used as a fallback — when a specific job has no City on file, or when there are no jobs scheduled at all for the day. Weekly Weather Watch uses your Settings home address for a 7-day outlook, then lists the jobs already booked on each rain-risk day; with no address configured, it simply produces nothing that week rather than reporting on a guessed town.

**Auto-save, no manual Save/Start/Stop:** every field saves the instant it changes — clicking a job's toggle, tabbing out of the time field, or selecting a day all save immediately. There is no separate "Save Config" button and no master "Enable proactive alerts" checkbox. The background engine starts automatically the moment any single job is switched ON, and stops automatically the moment the last enabled job is switched OFF — the engine's running/stopped state is fully derived from the job toggles, never a separate thing to manage.

**Important limitation — this requires AI-Prowler to actually be running.** The scheduler is a thread inside the desktop app's own process, not a separate Windows service. If AI-Prowler is closed, or your PC is asleep, nothing fires — there is no cloud-side scheduler keeping it alive. For a briefing to reliably arrive every morning, AI-Prowler needs to be open (or configured to launch and stay open) at that time.

**Run any job immediately:** each job has a "▶ Now" button that runs it on demand, regardless of its schedule — useful for testing a new configuration without waiting for the next scheduled time.

**View Log / Clear Log:** the log is the history of what Proactive Alerts did — when the engine started and stopped, each alert that ran, whether it emailed you ("sent … OK" / "FAILED") or had nothing to report, and any errors or warnings (such as no email recipient set). **View Log** opens the newest 200 lines of `~/.ai-prowler/scheduler_log.txt` in a read-only popup. The log looks after its own size — it keeps only the newest 500 lines. **Clear Log** empties it (after asking) and leaves one "Log cleared" line; your alerts and their settings aren't changed.

---

## 18. GPU Support

AI-Prowler detects NVIDIA GPUs automatically. The installer installs the correct PyTorch build (CUDA 12.8 for RTX 50xx/Blackwell, or CPU-only). The sentence-transformer embedding model (`all-MiniLM-L6-v2`) uses CUDA automatically when available, significantly speeding up indexing. All language reasoning happens in Claude, Muse, or Grok (cloud).

A GPU also helps **Lexi**: her own voice uses about 4 GB of graphics memory on an NVIDIA card (without one, she speaks with your device's voice when hers can't keep up), and **Live Lexi**, her moving face, needs an NVIDIA card with 12 GB. Built-in Intel or AMD graphics can't run Live Lexi; there you see her still photo while she talks. Everything else she does works on any PC. See **Lexi — your AI-Prowler assistant**.

The `all-MiniLM-L6-v2` model is multilingual — it supports English, Spanish, and 100+ other languages in the same semantic vector space. See **Section 15a** for full bilingual language support documentation.

### Blackwell (RTX 50xx) Note

PyTorch stable does not yet include CUDA 12.8 compute kernels for Blackwell SM 12.0+ architecture. Embeddings run on CPU on RTX 50xx cards even though CUDA is detected. This affects only indexing speed, not search quality or Claude/Muse/Grok's reasoning.

---

## 19. Debugging & Log Files

### Log File Locations

| Log File | Location | Contents |
|---|---|---|
| Install log | `C:\Program Files\AI-Prowler\install.log` | Full installer output |
| MCP server log | `C:\Program Files\AI-Prowler\mcp_server.log` | All MCP server activity (current session) |
| MCP server log (prev) | `C:\Program Files\AI-Prowler\mcp_server.log.1` | Previous session |
| Subscription cache | `C:\Program Files\AI-Prowler\subscription_cache.json` | Cached subscription registry |
| SMS inbox | `~/.ai-prowler/sms_inbox.json` | Inbound SMS/WhatsApp messages |
| SMS thread log | `~/.ai-prowler/sms_threads.json` | Outbound SMS thread history per crew member |
| Proactive Alerts log | `~/.ai-prowler/scheduler_log.txt` | Every scheduled job run — sent / nothing to report / error, capped at 500 lines |
| File Watchdog log | `~/AI-Prowler/logs/file_watchdog.log` | Real-time auto-indexing activity — every file detected and indexed |
| Scheduled Task (index) log | `~/AI-Prowler/.rag_update.log` | Full output of every Windows-Task-Scheduler-triggered index update |
| Scope-routing skip log (Business Server) | `~/AI-Prowler/logs/index_scope_skips.log` | Shared across the File Watchdog, Scheduled Task, and GUI Update buttons — one line per file skipped because it didn't safely match a collection scope rule |

### MCP Server Log

The MCP log is the most useful for debugging Claude Desktop and Claude.ai connection issues. It captures startup sequence, tool calls, authentication, and subscription checks.

### Common Debug Workflow

**Problem: Claude, Muse, or Grok says it can't find information that should be indexed**
1. Open the log and find the tool call for `search_documents`
2. Check the similarity scores — if all are below 0.3, the content may not be well-represented
3. Try `get_database_stats` to verify the file is actually indexed
4. Try `read_document` to see the raw extracted text

**Problem: Claude.ai connector fails with "MCP server error"**
- HTTP server not running → click **Start HTTP Server**
- Cloudflare Tunnel not running → click **Start Tunnel** (or check Windows Services for `cloudflared`)
- Bearer token mismatch → re-enter your token in Settings and in Claude.ai

**Problem: Cloudflare Error 1033**
Error 1033 means `cloudflared` is running but cannot reach the local AI-Prowler HTTP server.
1. Is the HTTP server running? Open a browser on your PC and navigate to `http://localhost:8000/health` — should return `{"status":"ok"}`.
2. Is `cloudflared` running? Check Task Manager → Details for `cloudflared.exe`.
3. If `cloudflared` was started before the HTTP server, restart `cloudflared` after the HTTP server is confirmed running. Correct startup order: Start HTTP server first → then `cloudflared` connects to it.

**Problem: Cloudflare tunnel credentials missing**
1. Run `cloudflared tunnel login` — browser opens to Cloudflare, downloads `cert.pem`
2. Run `cloudflared tunnel token <tunnel-name>` — restores the credentials JSON
3. In AI-Prowler Settings → Stop Tunnel → Uninstall Service → Activate Tunnel Service

**Problem: SMS not sending**
1. Run `check_tools_status` — Claude, Muse, or Grok will report which SMS tools are configured and which are missing credentials
2. Check that your Twilio/SignalWire/Vonage Account SID and Auth Token are correct in Settings → SMS Configuration
3. Verify your from-number is correctly formatted (E.164: `+15555551234`)

**Problem: Inbound SMS not appearing (`check_sms_inbox` in personal mode, `check_sms_replies` in server mode)**
1. Verify the HTTP server is running and the Cloudflare Tunnel is active
2. In your Twilio Console, confirm the webhook URL for your phone number is set to `https://your-tunnel-domain/sms-webhook`
3. Check `mcp_server.log` for any webhook POST entries
4. In server mode, `check_sms_replies` only shows replies to threads *you* personally sent — if the reply was to a text a different employee sent, ask them to check instead, or the owner can pull it from `sms_inbox.json` directly.

**Problem: HELP auto-reply not being sent, or a generic message is sent instead of the configured one**
1. Confirm a message is actually entered in Settings → SMS / Text Messaging → HELP reply message — a blank field means no reply is sent by design.
2. Check `check_sms_inbox` for the HELP message itself — if it never appears there at all, Twilio intercepted it before it reached AI-Prowler. This is expected, unavoidable behavior on standalone Toll-Free numbers (see §11 → HELP Auto-Reply); it is not an AI-Prowler bug.
3. If the number is a long code (not Toll-Free) and HELP still doesn't appear in the inbox, treat it the same as any other inbound-SMS-not-appearing problem above.

**Problem: Website consent form submits but nothing shows in `list_sms_consents`**
1. Confirm the `<script>` tag's `data-endpoint` attribute matches exactly the URL shown in Settings → SMS / Text Messaging → SMS Consent Form Endpoint URL (copy-paste it rather than retyping).
2. Verify the HTTP server and Cloudflare Tunnel are running — the endpoint is unreachable if either is down.
3. Open the browser DevTools Console on the page with the form and check for a fetch error after submitting — a "Failed to fetch" with no other detail usually means the tunnel is down or the URL is wrong, not a form problem.
4. If the form has a field named `website`, make sure it's genuinely empty on submission — that field is a spam honeypot and any value in it causes the submission to be silently discarded by design.

### Automatic Cleanup of Background Job Files

The background-jobs spool folder (`~/.ai-prowler/jobs/`) cleans itself: on every server startup and every new background-job launch, files older than **48 hours** are deleted automatically. Stuck "running" jobs get their process checked — dead ones cleaned up, live ones after 2 days killed.

---

## 20. Troubleshooting

**Claude Desktop can't see AI-Prowler tools**
1. Check that AI-Prowler is installed in `C:\Program Files\AI-Prowler\`
2. Restart Claude Desktop completely
3. Start a new conversation (not an existing one)

**Cloudflare Error 1033**
See Section 19. Most common cause: `cloudflared` starting before the HTTP server, or tunnel credentials missing from `~/.cloudflared/`.

**Indexing is slow**
- Enable GPU in Settings if you have an NVIDIA card
- Use Smart Scan to skip file types you don't need

**Errno 22 / double backslash error on indexing**
Known bug on some Windows builds. The launcher sets `HF_HOME` explicitly to prevent this. If it persists after reinstall, contact support.

**SMS sends but customer doesn't receive it**
- Verify the customer's phone number in the Customers sheet is in E.164 format (`+15555551234`) or a 10-digit US number
- Check that the correct Cell Carrier is set if using email-to-SMS gateway
- Twilio/SignalWire messages can be verified in your provider's message log dashboard

> **Note:** AI-Prowler requires **Windows 11** and does not support Windows 10.

---

## 21. Uninstalling

Run the uninstaller from `C:\Program Files\AI-Prowler\uninstall.exe` or use Windows Settings → Add or Remove Programs → AI-Prowler.

The uninstaller removes all AI-Prowler application files and Python (if installed by AI-Prowler), and offers to remove the RAG database, tracking files, self-learning knowledge base, and the job tracker database (default: keep all — safe for reinstall).

---

## 22. Self-Learning System

### Overview

The Self-Learning System gives AI-Prowler a persistent, semantically-searchable memory separate from the main document RAG. When you tell Claude, Muse, or Grok "learn this" — or when Claude, Muse, or Grok detects a correction or insight during conversation — the fact is written to a structured JSON file and indexed in ChromaDB. The next time a related question comes up, Claude, Muse, or Grok calls `search_learnings` first, finds the stored fact, and applies it automatically.

No GPU. No training. New knowledge is queryable within roughly 1 second of being recorded.

### The Self-Learning MCP Tools

| Tool | Purpose |
|---|---|
| `record_learning` | Save a new fact, lesson, or correction |
| `search_learnings` | Semantic search the knowledge base |
| `list_learnings` | Browse by category / status / tag |
| `get_learning` | One learning's full record (JSON) |
| `update_learning` | Modify an existing learning |
| `delete_learning` | Permanently remove a learning |
| `get_learning_stats` | Summary stats — totals, most applied |
| `get_learnings_report` | Return learnings as formatted text in-conversation |
| `export_learnings_file` | Export to JSON pack or spreadsheet file |
| `rebuild_learnings_index` | Rebuild ChromaDB index from JSON data file |
| `send_learnings_report` | Email a formatted HTML learnings report (available to all roles) |

### Learning Categories

| Category | When to use |
|---|---|
| `fact_correction` | Correcting an outdated or wrong fact |
| `business_insight` | What worked or didn't in business |
| `project_learning` | Lessons from a specific project |
| `process_improvement` | A better way to do something |
| `failure_analysis` | Something went wrong — document to prevent recurrence |
| `best_practice` | Proven approach to adopt going forward |
| `client_preference` | Client-specific preferences or requirements |
| `technical_note` | Technical fact, configuration, or gotcha |
| `general` | Catch-all |

### Learning Source Attribution

AI-Prowler automatically stamps the identity of whoever recorded a learning — no manual action required.

- **Personal mode** — owner name from Settings is stamped in the `source` field automatically.
- **Server mode** — the authenticated employee's name is resolved from their bearer token and stamped in the `recorded_by` field. If no name is configured, falls back to their role (e.g. `field_crew`).

Attribution appears in `list_learnings` and `search_learnings` output so you always know the provenance of each learning.

### File Locations

- Learnings data: `~/.ai-prowler/ai_prowler_learnings.json`
- ChromaDB collection: `ai_prowler_learnings` (inside the main RAG database folder)

---

## 23. Welcome Page & Update Notifications

### Welcome Tab

The **🏠 Home** tab is the first screen when AI-Prowler launches. It has Lexi's card, **🧭 Set up AI-Prowler**, the welcome note with what's new, and update notifications.

### Update Push Notifications

AI-Prowler checks for updates on launch by reading a version file from the public GitHub repository. If a newer version is available, a notification banner appears with **📥 Download Update**. Nothing is updated until you click it.

**No update notice?** Open **Help → 🔔 Notifications Status** and click **Refresh Now**. AI-Prowler asks GitHub right away and shows the new version, or tells you GitHub couldn't be reached. If the connection drops, it tries another way by itself, and again every 10 minutes.

**Downloaded but not installed yet (2026-10-21).** **Download Update** only *stages* the new files — they are installed the next time AI-Prowler starts. When the download finishes, AI-Prowler now says so plainly (**"Update downloaded — NOT installed yet"**) and offers **🔄 Restart Now** or **Later**. Restart Now closes AI-Prowler cleanly (same as File → Exit) and starts it again, which installs the update. If you choose Later, a reminder with its own Restart Now button stays on the status bar and on the Home tab (the Server tab in server mode) until the update is really installed — so a server left running can no longer sit on the old version without anyone noticing.

### Footer Text

The footer at the bottom of the Welcome tab can be customized by the AI-Prowler admin via a push to the public GitHub `welcome_ad.json` file. The default text is shown until the network fetch completes.

### Newsletter Opt-In

A dismissible banner — "📬 Get AI-Prowler updates and usage tips by email" — appears on the Home tab for anyone not already subscribed. Enter an email and click Subscribe, or click the ✕ to dismiss it for the current session (it reappears next launch, since it only fully disappears once you've actually subscribed).

**Double opt-in:** clicking Subscribe doesn't add you to the mailing list immediately. It sends a confirmation email first, and the banner changes to "📬 Check your email to confirm your subscription" with a **Dismiss** checkbox next to it. You're only added to the active list once you click the confirmation link in that email — this protects against typos in the email field and confirms the address is actually reachable. Checking Dismiss hides the reminder permanently (not just for the session); if you want it back — for example, to resubscribe with a different address — use **Reset Newsletter State** in Help → Notification Status, which clears your local subscription state entirely and brings back the original Subscribe form.

This is a separate, purely opt-in mailing list — independent of licensing or telemetry. Subscribing or not has no effect on which features are available, and unsubscribing (via the link in any newsletter email) doesn't affect your license or account in any way.

### Setup Center — What the Status Lights Mean

The **Setup Center** is the panel on the Home tab — look for the "🧭 Set up AI-Prowler" header. It’s a step-by-step guide for new users, and for adding new capabilities later (connecting an AI, phone access, the Jobs app, and more). You start by answering "What do you want AI-Prowler to do?" — your answers build your personal setup plan, and the header shows a status light plus "N of M done" so you always know where you stand.

Each step has its own light:

- 🟢 **Green** — the step is done.
- 🟡 **Yellow** — partly done (started, or half-configured).
- 🔴 **Red** — not done yet.
- ⚪ **Grey** — you skipped this step (it can be undone later with the step’s **Undo skip** button).

The overall light follows one simple rule: **red is reserved for the core steps you chose yourself.** Those are the four steps that come with "🔎 Ask questions about my own files" — **Index your first folder**, **Connect your AI**, **Keep your index up to date**, and **Teach AI-Prowler**. If any of those isn’t finished, the overall light stays red.

Everything else shows yellow until it’s done — requirements pulled into your plan automatically (Phone access, the Jobs app, Email), and other steps you chose yourself that aren’t core (crew routes, scheduled analyses). The overall light turns green when every step in your plan is finished.

Two things that never happen: a skipped step never shows red — it counts as decided. And steps you never chose are invisible to the light — they can never turn anything red.

**New installs get a nudge (2026-10-21).** On a brand-new install, **➕ Add a service** blinks red until you've opened (and closed) the service picker, then turns green; next, **🧭 Set up AI-Prowler** blinks red until clicked, and opens straight to the first unfinished step. Existing users never see the blinking.

**Connect your AI** has two tabs: **Claude Desktop** — free, no subscription, nothing to link on your phone — and **Phone / web** for Claude, Grok or Muse on any device (needs the $10/month mobile subscription → activation code → your personal connector URL).

**Connect your AI turns green by itself (2026-12-23).** On a personal AI-Prowler, the first time a signed-in Claude, Grok or Muse uses it, the step is marked done. (A server doesn't check or count this.) An Agent API Key doesn't count: it runs the agents and Lexi, but it doesn't connect a chat app. If your AI is connected but hasn't been used yet, click **✓ I've connected my AI**, or tell Lexi "done" twice.

#### On an AI-Prowler Server: Set up AI-Prowler and Add a service

The **🖥️ Server** tab has the same panel (2026-12-23), with only what a server has. The owner uses it, at the server PC.

- **Steps:** index company documents · server link (the AI-Prowler IT team sets the address up) · add your team · keep the index up to date · learnings, plus the steps of the services you add.
- **➕ Add a service:** company documents, scheduled AI analyses, email, service business (Jobs app), tickets (Service Desk), CRM, Estimator and the HR apps. Ticking or unticking the Service Desk, CRM, Jobs or HR switches it on or off for the server after a restart; nothing you've saved is lost. A service you're already using stays on even if you never ticked it here.
- **Not listed:** the mobile subscription, the Remote app and Claude Desktop on this PC. Those belong to a personal AI-Prowler.
- **What's already set up shows by itself.** Email, jobs, tickets, CRM, estimates, HR and scheduled analyses the server already uses are in the list without anyone choosing them, so **Add more** offers only what's missing.
- **Connect your team's AI** is help, not a step: it isn't checked and doesn't count, here or with Lexi. **Show how** gives the server's connector URL to copy or email. Each person signs in with their own token, so there is no shared token on that window.

**Scheduled analyses** says up front what it needs: the Claude Code CLI on this PC, signed in with a Claude Pro (or higher) account — with buttons to install it, sign in, or skip for now.

**Crew routes** (2026-10-22): where routes start and end, whether to email a route when it's built, and — new — the **Plan Week distance** (Section 10 → Week Plan Distance (miles)). It explains the Jobs app's any-AI buttons instead of installing Claude Code: there is nothing to install for AI routing any more.

---

## 24. Heartbeats & Analytics

### Anonymous Daily Heartbeat

AI-Prowler sends a small daily anonymous heartbeat to a Cloudflare Worker so the developer can see how many installs are active and which versions are deployed.

**What's sent:**
- A random `install_id` (UUID, generated once per install, never tied to a name or email)
- AI-Prowler version — the actual `edition` from `config.json` (`home`, `personal`, or `business`)
- `mode` — the actual mode from `config.json` (`personal` or `server`)
- OS string (e.g. `Windows 11 64-bit`)
- Number of chunks currently indexed
- Number of MCP tool calls in the last 24 hours (total count only, no per-tool detail)

**What is NEVER sent:**
- Your name, email, or IP address
- Document content, queries, or file paths
- Bearer tokens or any credentials
- Self-learning data
- SMS message content

### How to Turn Off

Set `"heartbeat_enabled": false` in `config.json` and restart AI-Prowler.

### Heartbeat Schedule

- First heartbeat: ~5 minutes after first launch
- Subsequent: every 24 hours
- Server-side 12-hour throttle prevents duplicates

---

## 25. Jobs PWA App

### What It Is

The Jobs App is a mobile-friendly web app for field crew and business owners to manage the day's work without opening a Claude, Muse, or Grok conversation — clock in/out, view the schedule, build and follow routes, take job photos, message customers, and send invoices, all from a phone in the truck. It reads and writes the exact same SQLite-backed job tracker database Claude, Muse, or Grok uses through its MCP tools — the app and talking to Claude, Muse, or Grok are two paths into one dataset, never two separate systems. Since the job tracker's canonical store is a database rather than a spreadsheet you'd open in Excel, **the Jobs App is the primary day-to-day view into that data for a person** — Claude, Muse, or Grok handles conversational and bulk work, the app handles the moment-to-moment tapping-on-a-phone work. Clocking in from the app and later asking Claude, Muse, or Grok "what's my schedule tomorrow?" from the same phone's browser both see the identical, up-to-date data.

### Setup & Access

1. **Turn on Remote Access first** (Section 7) — the Jobs App is served over the same Cloudflare Tunnel used for Claude.ai mobile access. Personal mode: Settings → Remote Access → Start HTTP Server + Subscribe + Configure. Server mode: see Section 9.
2. **Open the app URL** — `https://your-tunnel-domain.ai-prowler.com/jobs/`. The exact URL is also shown on the **Small Business tab** next to "Jobs App URL."
3. **Install to the home screen (recommended)** — **iPhone:** open it in **Safari** → Share → Add to Home Screen. If the QR opened in another browser, copy the link into Safari first (or set Safari as the default in Settings → Apps — the iPhone Camera QR scanner opens links in your default browser, not necessarily Safari). **Android:** open it in **Chrome** and tap the **Install** button on the page (or ⋮ → Install app). It then opens full-screen like a native app, no browser chrome, no app store needed.
4. **Log in once:**
- **Personal mode** — enter your single owner token (the same Bearer Token set in Settings → Remote Access).
- **Server mode** — each employee enters their **name** and their own personal token, set up for them in the Admin tab. What they then see depends on their role: **field crew** see only their own assigned jobs (schedule, board, calendar, route, database rows); **owner, manager and staff** see every crew's jobs. See **Server Mode — Roles and What Each User Sees** below.
5. **Login persists on the device** — not tied to the browser tab or the app staying open. Closing or restarting the app never signs you out. To switch users or sign out, use **Sign Out / Change Device** on the Profile tab.

**Which version is my phone running? (2026-10-21)** A small badge in the top-right corner shows the app's version, e.g. `v9.3.0 · a1b2c3`. Tap it: it checks with AI-Prowler and turns **green ✓ latest**, or **red → v… — tap to update** when a newer app is waiting; tap again to load it. The Remote, HR Admin and HR Portal apps have the same badge. Support may ask you to read it out.

**"Settings aren't filled out" (2026-10-21).** If the business details invoices and receipts need (Tax Rate, Business Name, Address, Phone, Email) aren't all saved yet, a warning lists exactly which ones are missing, and its button opens the Settings card. It disappears as soon as the last one is saved. Field crew, who can't open Settings, never see it.

### Jobs Setup Popup — Skipping What You Don’t Need Yet

When you set up the Jobs app from the Setup Center on AI-Prowler’s Home page, a setup popup walks you through three sections:

1. **Your business** — name, address, tax rate, and the other details printed on invoices and receipts.
2. **Customers** — add your first customer, or import a whole list from a CSV file.
3. **The Jobs app on your phone** — scan the QR code (or copy/email the link), install the app, and sign in.

You don’t have to do everything at once. Sections 1 and 2 each have their own **Skip** button, so you can get going and come back later. Each skipped section shows a note: you can add the data anytime in the Jobs app → Database tab — and the skip clears itself automatically as soon as the real data is entered. Section 3 can’t be skipped: the Jobs setup only counts as complete once the app has signed in from a phone.

### How to Create a New Job (Add a Job)

You can add a job three ways — all three open the same **Add New Job** form:

- **Jobs tab** → tap the purple **+ Add** button at the top right (next to the 🧙 getting-started button).
- **Calendar tab** → tap an empty day to open Add New Job with that date already filled in, or tap a day that has jobs and then **+ Add Job** to add another on that day.
- **Database tab** → **Jobs_Schedule** → **+ Add**.

Then fill in the form:

1. **Customer** — pick the customer from the list. The street address, city, state, ZIP, customer type and time window fill in from the customer's record. The customer must exist first: add new customers in **Database tab → Customers → + Add** (or in the CRM app). The **Job ID** is assigned automatically.
2. **Service Date** — the day of the job. For a multi-day job also set **End Date** (leave it blank for a single day). Leave the date blank and set **Job Status** to **Unscheduled** if it isn't booked yet.
3. **Schedule Type** — **Soft** (flexible: Start Time and End Time are the window the work must fit in) or **🔒 Hard** (a committed start time: enter Start Time and **Est. Duration**; End Time is calculated).
4. **Service Type** — e.g. Window, Pressure, Gutter Cleaning (suggestions come from your Services_Pricing list).
5. **Crew / Technician** — who does the job. On a server you tick team members instead of typing names.
6. Optional: **Notes**, **Recurrence** (One-time, Weekly, Monthly…), **Quote Amount** and **Discount Applied**, **Payment Status**, and **No Sales Tax** for a tax-exempt job.
7. Tap **Create Job**. The new job appears on the Jobs tab, the Board and the Calendar right away.

Tip: you can also just ask Lexi, Claude, Muse, or Grok — for example *"Schedule a window cleaning job for Jane Smith next Tuesday"* — and it creates the job with `create_job` after showing you what it will add.

### What It Can Do — Tab by Tab

The app has ten bottom-nav tabs: **Jobs**, **Board**, **Route**, **Calendar**, **Clock**, **Photos**, **Messages**, **Database**, **Reports**, **Profile**. (**Reports** appears in personal mode and, in server mode, for the owner only.)

**Jobs** — today's schedule at a glance, split into a **Today** section and an **Upcoming** section. Each job is a card showing its ID, customer, service type, status badge, time window, city, and assigned crew. Tapping a card opens the full job-detail popup: clock in/out for that job, add notes, and — for any unpaid, un-invoiced completed job — a green **🧾 Create Invoice** button that opens a pre-filled form (quote, discount, tax rate, service type, description, payment terms) with a live Taxable / Tax / Total Due strip that recalculates on every keystroke. The job edit form also has a **No sales tax** checkbox (after Payment Status) for tax-exempt jobs — when enabled, invoices compute $0 tax and the job shows a 🚫🧾 badge on Board cards. Once an invoice exists, **Email Invoice** / **Text Invoice** buttons send it directly from the app.
- If today's route has been **approved** (Route tab → Approve — see Section 10), a tappable **"📍 Today's route is ready — tap to navigate"** banner appears at the top of this tab, above the job list. Unapproved/experimental routes show no banner.
- A refresh button (spinning-icon control, top-right) manually re-fetches the list. Simply navigating to this tab also refreshes it automatically — you'll never see stale data just from switching back to it.

**Board** — the live kanban/grid Job Board described in **Section 10 → Job Board**: Scheduled / In Progress / Completed columns, drag-and-drop to reschedule or reassign, polling `get_board_updates()` roughly every 60 seconds so it reflects crew activity without a manual refresh. The exact same markup renders for every role — owner, manager, staff, field_crew — in both Personal and Server mode; what actually differs is only which rows come back from the server (the same crew-scoping every other job-tracker tool applies), never anything role-specific on the client side.

Board columns, order and clean-up (2026-10-23):

| Column | Order (top → bottom) | When a card leaves the Board |
|---|---|---|
| **Unscheduled** (no Service Date) | by Job ID | never — until it gets a date |
| **Scheduled** | oldest date first; within a day, approved route order, then start time | never — a job past its date stays (and says how late it is) |
| **In Progress** | same as Scheduled | never |
| **Complete** | **newest date first**; within a day, route order / start time | **Unpaid or Partial: never. Paid: 7 days after the job's date** (the job's own date, not the day it was marked paid) |
| **Cancelled** | newest date first | 7 days after it was last edited |

- **⏰ N days late** — shown on Scheduled / In Progress cards whose date (end date for a multi-day job) has passed.
- **💳 Unpaid · N days** (or **Partial · N days**, **Not paid · N days**) — shown on Complete cards not paid yet, counting from the job's date.
- Nothing is deleted when a card leaves the Board — the job stays in the Database tab, Reports and every AI tool.

**Calendar** — a rolling 2-week day-by-day agenda, followed by a scrollable 12-month overview grid. Tapping any day, past or future, in either view opens a modal listing that day's jobs.
- The 12-month overview also shows 🔮 dashed **projected** entries for recurring customers' future visits across the full year — view-only planning aids synthesized from each customer's frequency + last service date, landing on the customer's **Preferred Day(s)** when set (2026-10-21). They are not real jobs: they can't be tapped, scheduled, or edited, they never create database rows, and a real job on the same date suppresses its projection. A legend at the top of the overview explains this.
- Any day whose route has been **approved** shows a small tappable **📍** icon — next to the date header in the 2-week agenda, next to the day number in the 12-month grid, and as a full "Route for this day — tap to navigate" banner inside the day-tap modal. Unapproved routes show no icon. This works for *any* date with an approved route, not just today, which is what makes it practical to build and approve routes for several days ahead of time and still have each one reachable later from the Calendar.
- Auto-refreshes every time you navigate to this tab.

**Route** — pick a day, check it for problems (prescreen), build the day's route, adjust the stop order (▲▼, drag ✋, edit ✏️, remove 🗑️), pin stops with 📌 "Fix stop #", approve it, and send the route or a phone link to the crew. Approving (**Approve — Allows Email & Link Viewing**) allows emailing the route and makes its link viewable on the Jobs and Calendar pages — it never changes any job's time window, and un-approving fully undoes it. Where each route starts and ends is set by **Route Origin Mode** (see #### Route Origin Mode). Whether approving a route also emails it automatically is set by **Email Route On Approve** — the **📧 Email Approved Route Now** button sends an approved route on request either way (see #### Email Route On Approve). In server mode field crew work only with their own route.
- **Map size:** drag the bar under the map **down** to make the map bigger, **up** to make it smaller — on a phone and, since 2026-10-21, on a PC too. When map and stop list no longer fit, the Route screen scrolls.
- **The route buttons** (one row, short labels on a phone): **Route Selected Date** (free and instant — orders the jobs by real drive time), **📋 Copy AI Route for Any AI** (📋 Any AI), **🗓️ Plan Week with Any AI** (🗓️ Week) and **📧 Email Approved Route Now**.

**📋 Copy AI Route for Any AI (2026-10-22).** For a smarter plan than Route Selected Date — fixed appointment times respected, soft jobs fitted into the gaps, real drive times — without any Claude CLI or setup:
1. Pick the day (and, in server mode, the crew) and tap **📋 Copy AI Route for Any AI**. The day is pre-checked first (the same prescreen as building a route); if it finds problems you can fix them first or carry on.
2. A sheet shows the prompt, its **route code** (`RT-…`, good for 24 hours) and which AI-Prowler made it. It's already copied (if your phone refuses, tap **📋 Copy**).
3. Paste it into **Claude, Muse, Grok — any AI chat that has AI-Prowler connected** — on your phone or computer, and send. You can watch the AI read the jobs, get the drive times, reason through the order and save the route.
4. When it says it's done, tap **Refresh route** (or reopen the Route tab), review the stops, and **Approve** as usual.

*If you have more than one AI-Prowler connected* (for example your personal one and your company's server), the AI first checks the route code against each and then uses **only** the AI-Prowler that made it — so a route can never be saved to the wrong computer. A code can only change the day (and crew) it was made for. In server mode, field crew always plan their own day.

**🗓️ Plan Week with Any AI (2026-10-22).** Groups nearby work onto the same day:
1. Tap **🗓️ Plan Week with Any AI** and pick the week (any day in it — it starts on the Route tab's week). Tap **📋 Copy week prompt** (`WK-…` code) and paste it into your AI chat.
2. The AI looks at the week and **suggests** moving soft jobs so jobs within the **Week Plan Distance** of each other (Section 10, default 5 miles) share a day. AI-Prowler checks every suggestion: only **soft** jobs move — hard/committed jobs never do — and never onto a past day, a non-working day, or a day outside the job's (or customer's) **Preferred Day(s)**. Only the date changes; the job's time window stays. Closed, in-progress, paused and multi-day jobs stay put. Suggestions that break a rule are turned down with the reason.
3. Back in the app, tap **📥 Check for suggestions**. Each suggested move is listed (job, customer, from → to, and why). **Untick** any you don't want, then **✅ Approve selected** — only the ticked jobs move (each is checked again first; a job that changed in the meantime is skipped). Or **Dismiss** to close the suggestion without moving anything. Nothing changes until you approve.
4. Then route each day as usual (Route Selected Date or 📋 Copy AI Route).

> **The old 🧠 Run AI Route button is gone (2026-10-22).** It ran the Claude Code CLI in the background with each person's own Claude token. 📋 Copy AI Route replaces it: no CLI, no token, nothing to wait on blindly — and it works with any AI chat.

**Clock** — shows active clock-in status and a simple manual clock in/out control, the same underlying action as asking Claude, Muse, or Grok to clock you in or out.

**Photos** — attach job photos straight from the camera or camera roll.

**Messages** — the SMS/WhatsApp thread view, where SMS is configured (Section 11). Checking for new replies is a deliberate manual action (a button press), not automatic, so opening this tab never silently fires an outbound API call.

**Database** — a raw, tab-switchable table view of every table in the job tracker (Jobs_Schedule, Customers, Invoices, Quotes, TimeLog, Route_Planner, Services_Pricing, Settings, Commands) — this is the app's general-purpose, row-level view into the same SQLite database Claude, Muse, or Grok reads and writes, for anything the Board and Jobs tabs don't have a purpose-built screen for. (Labeled "Database" in the app; still called the "Sheet" screen internally and in a few places in this guide — same tab, same name change reflecting that there's no underlying spreadsheet file anymore.) Every row is editable via a generic edit form, and tables that support it have a **+ Add** button for appending a brand-new row.
- A manual refresh button next to the table tabs re-fetches whichever one is currently open, in place — no need to switch tabs away and back just to see new data. Switching between table tabs has always re-fetched fresh data on every switch.
- The Customers table's **⇅ ID** button cycles the CustomerID sort: default order → ascending → descending. It's numeric-aware (`CUST-2026-10` sorts after `CUST-2026-2`), and sorting is view-only — it never changes the database order.
- After you save an edit, the table keeps your scroll position instead of jumping back to the top-left — handy when working across a wide table.
- Any cell whose value is a URL (`Route Map URL`, `Waypoint Map URL`) renders as a real tappable **"📍 Open in Maps"** link — in both the row-edit form and the plain table list view — instead of unclickable raw text.
- Auto-refreshes every time you navigate to this tab.
  - In the **Jobs** table, the **Tax Disabled** column (right after the Tax column) shows ✓ for tax-exempt jobs and — for taxable ones. See **No Sales Tax** in Section 10.

**Reports** — weekly revenue (collected and still owed), hours, **tax collected**, stale customers and customer reminders. Owner only in server mode.
- The **🧾 Weekly Tax Collected** card tracks the sales tax you're collecting, week by week. Each week gets a bar, split two ways: **solid bars = tax actually collected**, **hatched bars = projected/outstanding tax** (what's still owed).
  - The table under it has four columns: **Week**, **Actual Tax**, **Proj Tax**, **Total Tax**.
  - **The math:** collected = invoice tax × (amount_paid ÷ total_due) — a half-paid invoice with $100 of tax counts as $50 collected. Projected = tax − collected. Tax-exempt jobs (`No Sales Tax`) contribute $0.
  - Tax is frozen when the invoice is created — tax = (quote − discount) × rate — so the chart never shifts under you after the fact.
- The **📅 Net Revenue (after sales tax)** card (2026-10-21) shows net revenue month by month: **actual** plus **projected**, with this year's total. Sales tax is taken off invoiced jobs once; a job that isn't invoiced yet is an estimate before tax, so nothing is taken off it.
- **Range (2026-10-23):** **Weeks each direction** now defaults to **52** — a full year back and a year ahead (4, 8, 12 and 26 are still there). Every chart covers that whole range, including the monthly Net Revenue chart, which also shows the total for the whole range. The charts are wider than the screen, so **scroll sideways**; each one opens scrolled to this week / this month.
- **🔮 recurring visits count everywhere as projected** — revenue, tax, hours and Net Revenue — up to the end of the range, even though they aren't scheduled jobs yet. Each visit is valued at the customer's **Net Price** (or Standard Quote less Discount). **If the customer has no price filled in, it uses that customer's most recent priced job** (Quote less Discount), plus 7% projected tax. A customer only gets 🔮 visits when they have a **Frequency** and a **Last Service Date** — the same rule as the calendar.

**Profile** — the logged-in user's info (in server mode: name and role) and **Sign Out / Change Device**.

### Personal Mode vs. Server Mode

| | Personal mode | Server mode |
|---|---|---|
| Login | Single owner token, fetched automatically from AI-Prowler's own config — nothing to set up per user | Each employee's name + own personal token, configured in the Admin tab |
| Data shown | Every job in the job tracker, on every tab | **By role:** field crew see only their own assigned jobs (same filtering on every tab); owner, manager and staff see every crew's jobs |
| Screens | All ten tabs | Reports for the owner only; field crew don't get the Settings, Services_Pricing, Quotes and Invoices tables |
| Setup | Automatic — same app, same login flow, no extra configuration | Requires each employee to be added as a user first (Section 9) |

### Server Mode — Roles and What Each User Sees

In server mode the Jobs App is shared by everyone the owner has added in the Admin tab. Each person logs in with their name and personal token, and the **role** set for them in the Admin tab decides what they get. The full table is in **Section 9 → Roles and Scopes in the Jobs App**; in short:

- **owner** — everything, including the Reports screen.
- **manager** and **staff** — every crew's jobs, routes and database tables; no Reports screen. Staff is the crew-lead tier: unrestricted for jobs, even though staff don't manage users.
- **field_crew** — only the jobs assigned to them (by name in **Crew / Technician**): their own schedule, board, calendar, route, clock entries and photos. Customers are readable (gate codes, access notes, on-site contact); Settings, Services_Pricing, Quotes and Invoices are not available.

Knowledge-base **scopes** (Section 9 → Scopes) do not change what anyone sees in the Jobs App — they only affect document search.

Good to know:
- A job with no name in **Crew / Technician** is invisible to field crew until someone assigns it.
- The top bar and the Profile tab show who is logged in and their role — useful when several people share a tablet.
- If a role is changed in the Admin tab, the person sees the change the next time they log in.

---

## 26. Remote PWA App

> **Personal mode only.** Unlike the Jobs App (Section 25), the Remote PWA is not available in Business Server mode at all. It gives whoever's logged in full access to browse and write files anywhere on the machine, manage the tracked-directory permission allowlist, and view system internals — appropriate for the single owner of a personal install, but not something to expose to individual field crew members on a shared company server. There is no per-employee scoping here the way the Jobs App has; if it were available in server mode, any employee with the login would effectively be remote-controlling the server machine itself, not just their own job data.

### What It Is

The Remote PWA is a standalone, human-facing dashboard for managing your own personal AI-Prowler install from any phone or browser — separate from the Jobs App (field-service focused, Section 25) and separate from the MCP connection Claude.ai uses to actually reach your knowledge base. Where the Jobs App is about running the day's work, the Remote PWA is about checking on and administering AI-Prowler while away from the PC it runs on: browsing files, running a search, managing permissions, reviewing self-learning entries, checking the agentic task queue, and viewing system health — all without a Claude, Muse, or Grok conversation open.

### Setup & Access

1. **Turn on Remote Access first** (Section 7) — the same Cloudflare Tunnel and Bearer Token used for Claude.ai mobile access also serves this app. If you've already set up mobile access, there's nothing additional to configure.
2. **Open the app URL** — `https://your-tunnel-domain.ai-prowler.com/remote/`. It shows as **AI-Prowler Remote** in the browser tab.
3. **Install to the home screen (recommended)** — an install banner appears at the top of the page the first time you open it in the phone's browser. On **Android/Chrome** it shows a one-tap **Install** button (via the browser's install prompt); on **iPhone** there's one manual step — Apple allows no automatic install: (1) open the page in **Safari** (if the QR opened in another browser, copy the link into Safari first), (2) tap **Share → Add to Home Screen**. Once installed, it opens full-screen like a native app — no browser chrome, no app store needed. The banner never appears when the app is already installed (running standalone), and tapping **Later** dismisses it; that choice is remembered on the device, so it won't nag you again.
4. **Log in with your Bearer Token** — the same token from Settings → Remote Access. The session persists on the device.

The top-right **version badge** works like the Jobs app's (Section 25): tap it to check for a newer app.

### What It Can Do — Tab by Tab

The app has seven bottom-nav tabs: **Dashboard**, **Files**, **Search**, **Perms**, **Learn**, **Tasks**, **System**.

**Dashboard** — an at-a-glance status view, plus a **Quick Access** panel of shortcuts straight into the other six tabs.

**Files** — browse, download, and upload tracked files directly from the phone or browser, with no Claude, Muse, or Grok conversation needed. This is the human-usable counterpart to the `get_file_download_url()` / `get_file_upload_url()` MCP tools (Section 7 → File Transfer Tools), which let *Claude, Muse, or Grok* do the same thing programmatically during a conversation.

The tab has two sections: **Indexed Folders** (your tracked folders) and, below them, **Access-Only Folders** (readable by Claude, Muse, or Grok, never indexed — see §4). Both work the same way: **📥 Download** opens a folder browser (Open → / ← Back, **👁 View** for text and images, **⬇ Get** to download), and **📷 Upload** appears on folders with write access (a folder without it shows 🔒 Read only — turn write access on in the **Perms** tab). The difference is what happens to an upload: in an indexed folder it's saved **and indexed** into AI-Prowler; in an access-only folder it's **saved only — never indexed**, and the folder is not added to tracking.

**Search** — run a semantic search against your knowledge base directly from this tab, using the same underlying search `search_documents()` uses when Claude, Muse, or Grok searches on your behalf.

**Perms** — view and manage the readable/writable directory allowlist, the same permission set the `list_writable_directories()`, `grant_write_access()`, and `revoke_write_access()` MCP tools operate on. Useful for checking or fixing folder permissions without needing to ask Claude to do it. Turning write access **on** asks you to re-enter your Bearer token; turning it off is instant.

Below the indexed folders is the **Access-Only Folders** section (folders Claude can read but that are never indexed — see §4): type a folder path and tap **Add** (re-enter your Bearer token to confirm), tap **🗑** on a row to remove it (instant), and use a row's switch to give or take away write access. This is the same list as the desktop's Update Index panel and the `grant_access()` / `revoke_access()` tools. Like the whole Remote Control app, it's personal-mode only.

**Learn** — browse and search self-learning entries, add a new one (**+ Add Learning**), **edit** one (**✎ Edit** on its card opens the form filled in with its title, content, category, outcome, tags and context — change anything, or empty Tags/Context to clear them, then **✓ Save Changes**), or delete one (**🗑 Delete**, with confirmation) — all without a conversation, on the same knowledge base `record_learning()`, `update_learning()` and `search_learnings()` use.

**Tasks** — the agentic analysis task queue, grouped into **Due Now**, **Scheduled**, and **Completed / One-off**, with a **+ New Custom AI Task** form for defining a new one and **Edit** on each task. In Edit, every field can be changed — and cleared: emptying the Report folder or un-ticking every scope folder removes them, and First due can be emptied on a **Run once** task (a scheduled task always needs one, so the form says so instead of saving). Mirrors what `list_analysis_tasks()`, `get_pending_analysis_tasks()`, `create_analysis_task()` and `update_analysis_task()` work with.

**System** — **AI-Prowler Status** and **Database Stats** panels, the same information `check_ai_prowler_status()` and `get_database_stats()` return to Claude, Muse, or Grok.

### Personal Mode vs. Server Mode

**Personal mode only — not available in Server mode at all.** This matches the same restriction already documented for the underlying `get_file_download_url()` / `get_file_upload_url()` MCP tools (Section 7 → File Transfer Tools), which are also personal-mode-only for the identical reason: unrestricted file/permission/system access has no safe per-employee scoping story on a shared company server. The Jobs App (Section 25) is the field-crew-facing app for Business Server installs — it has the row-level scoping this app deliberately lacks.

---

## 27. Service Desk (tickets)

Service Desk tracks requests and problems from **Open → Assigned → In Progress → Fixed → Closed**, with **On Hold** as a side state. Customers can file requests from their phone, every ticket has one owner and a history, and Claude, Muse or Grok can run it all by chat or voice.

### Editions

| | Solo (Personal Mobile) | Business (server mode) |
|---|---|---|
| Who works tickets | The owner — every ticket goes to you | Owner, managers, staff, field crew |
| Customer requests (form, text, email, status page) | Yes | Yes |
| Your own tickets (to-dos) | Yes — can be switched off | Internal tickets for the team |
| Subcontractor tickets | Yes — can be switched off | Yes |
| Queues, assignment rules, round-robin | — | Yes |
| SLA timers with escalation | Simple due dates and reminders | Yes |
| Photos, documents, export, import, backups | Yes | Yes |

Service Desk is **not** part of the free Desktop edition.

### Turning it on — or off

Home tab → **➕ Add a service** → tick **🎫 File and track tickets (customer requests, to-dos)** → Save, then restart AI-Prowler. The Setup Center then has a **Service Desk (tickets)** step with the phone app's QR code, Copy and Email links and your customers' request-page link. (It's the same switch as Settings → **MCP Tool Configuration** → **Service Desk (tickets)**, so either place works; unticking it asks before turning Service Desk off.) It starts off on new installs (like Job Tracker) and stays on once tickets exist. Personal and server mode each keep their own choice.

Don't want a help desk? Untick the same group. Then Claude, Muse and Grok are offered none of the ticket tools, the Service Desk app and the customer request pages answer "turned off", and nothing runs in the background (no alerts, digests, email intake or texts). Your tickets stay saved, ready if you turn it back on.

### The Service Desk app

Open **https://your-tunnel-address/desk/** on your phone and add it to your home screen. The **Business** tab has the link ready under **🎫 Service Desk — Mobile URL for Tickets**: **📋 Copy**, **📧 Email** (with install steps) or **📱 QR** to scan from your screen — and the same for the customer request page, to put on your website.

- **Sign in** — personal install: your Bearer Token. Server: your AI-Prowler name and token (the same ones as the Jobs app). You're signed out after the same idle time as the Jobs app.
- **Top bar** — same as the Jobs app: the AI-Prowler icon and your name/role at the left, a green dot while connected (red = offline, changes won't save), **↻** to refresh whatever you're looking at, **🔔** phone alerts and **⎋** sign out. The small **version badge** top-right shows which build the phone is running — tap it to check (green = latest, red = tap again to update). When a new version is installed a **"A new version is available — Refresh Now"** banner appears; **Later** hides it until you change tabs.
- **On a phone** — every screen fits the width; the tab row and the Board scroll sideways on their own. Boxes use large text so iPhones don't zoom in while you type, and saving a note or a change keeps your place on a long ticket.
- **Tabs** — My tickets, Open, Overdue, Board (drag cards between columns), Closed, 📊 Reports (owner and managers), ⚙︎ Settings (owner).
- **⏱ waiting** — every open ticket's card shows how long it has waited since it was filed (minutes, hours, then days), red once it's past its due date, so you can see at a glance who has waited longest. Fixed and Closed tickets don't show it.
- **A ticket** — move it with the state buttons (a reason is asked for On Hold, reopening, "not fixed" and closing without the customer confirming); add photos with 📷 Camera or files with 📎 File; write an internal note or a reply to the customer or subcontractor; copy the customer's status link; schedule a re-do job in the Jobs app; download a PDF; write the resolution.
- **🔔 Alerts on this phone** — tap the bell to get alerts even when the app is closed. On iPhone, first add the app to the home screen (Share → Add to Home Screen) and open it from there.
- If someone else changes a ticket while you have it open, the app tells you instead of overwriting their change.

### How a ticket moves

| From | Can move to | Notes |
|---|---|---|
| Open | Assigned, Closed | Assigning someone moves it to Assigned by itself |
| Assigned | In Progress, On Hold, Fixed, Closed, back to Open | |
| In Progress | On Hold, Fixed, Closed, back to Assigned | |
| On Hold | In Progress, Closed | The SLA clock is paused while On Hold |
| Fixed | Closed, In Progress | Back to In Progress = "not fixed" |
| Closed | Assigned (reopen) | Goes back to the person who had it |

A written **reason** is required for: anything → On Hold; closing a ticket that wasn't Fixed first; Fixed → In Progress ("not fixed"); and reopening. The reason goes in the history; customers never see it.

The ticket page only shows the buttons **you** are allowed to press.

### Who can do what (team edition)

| | Owner | Manager | Staff | Field crew |
|---|---|---|---|---|
| Sees | Every ticket | Their queues + the shared inbox + their own | Unassigned tickets in their queue / shared inbox + their own | Tickets assigned to or filed by them |
| Assign | Anyone | Anyone | Only take an unassigned ticket themselves | Same as staff |
| Move state | Any move | Any move | Only on their own tickets; can't close or reopen | Same as staff |
| Reply to customer / edit / resolution | Yes | Yes | On their own tickets | On their own tickets |
| Internal notes | Yes | Yes | Yes | Yes |
| Watchers | Anyone | Anyone | Themselves (anyone, if they're the assignee) | Same as staff |
| Reports, export, triage | Yes | Yes | — | — |
| Settings, queues, import, backups, restore, delete | Yes | — | — | — |

**Private** tickets are seen only by whoever filed them and the owner. Customers see only their own requests; subcontractors only tickets shared with them (and can only mark their part done). In **Solo** you are the only internal user, so everything above is yours.

### Who is told what

| What happened | Who hears |
|---|---|
| New ticket with an assignee | The assignee |
| New ticket nobody owns yet | The owner and managers (Solo: your alert email/phone) |
| Ticket assigned | The new assignee |
| Customer replied, or says it's **not** fixed | The assignee (or owner and managers if nobody has it) |
| Reopened | The assignee (or owner and managers) |
| SLA 75% / overdue | The assignee; at **twice** the target the owner and managers |
| Any change of state | Every **watcher** — except the person who made the change and anyone already told above |
| In Progress, Closed (customer tickets) | The customer — one line, by email (or text if no email) |
| Each morning | Digest of overdue / due today / unassigned to the owner and managers. No email on a day with nothing to report |

Alerts go by email, by text if **Also alert by text** is ticked on the ticket, and to phones that turned on 🔔 alerts.

### A normal day

- **Owner / manager:** read the morning digest; open the **Open** tab and assign anything unowned (or ask Claude: "Triage the tickets"); watch **Overdue**; drag cards on the **Board**; close tickets once the customer confirms (or let auto-close do it); check 📊 Reports weekly.
- **Staff / field crew:** open **My tickets**; tap a ticket → **In Progress** when you start, add photos and a note, **Fixed** when done (write the resolution — it helps find the fix next time). Need a part or the customer? **On Hold** with the reason. Staff can take an unowned ticket from **Open**.
- **Solo:** everything comes to you. Use your own tickets as a to-do list with due dates; customer requests come in from the form, texts and email.
- **By voice while driving:** "What's on my plate?", "Start ticket 42", "Mark 42 fixed — replaced the latch", "Put 42 on hold, waiting on the part".

### When something isn't right

- **Someone can't see a ticket** — check who it's assigned to and its queue (table above). Staff stop seeing a ticket once someone else takes it.
- **A button is missing** — the page only shows moves your role may make; staff and crew need a manager to close or reopen.
- **"Someone else changed this ticket"** — reload; the app never overwrites a newer change.
- **Watcher can't be added** — the address must be a real email, and a ticket's own customer can't be a watcher. A name with no email on file: type the address instead.
- **Customer didn't get an update** — they only get In Progress and Closed; check their email/phone on the ticket and that **Tell customers (one line)…** is on in ⚙︎ Settings. Each reply shows whether it was sent.
- **App says "Service Desk is turned off"** — tick **Service Desk (tickets)** in Settings → MCP Tool Configuration and restart.
- **No phone alerts** — tap 🔔 on that phone again (iPhone: open it from the home-screen icon first).

### Customers and subcontractors

- **Request form:** https://your-tunnel-address/support/new — the customer enters a name, mobile number or email, and what they need; a 6-digit code confirms it's them. They get a link to their **status page**.
- **Status page:** shows only their own request and its public messages. They can reply, add photos, confirm the fix or say it isn't fixed, reopen within 7 days, and rate the job once it's closed. A subcontractor's page also has **My part is done**.
- **Replies** you send go out by email (or text if there's no email) with the status-page link. Each message shows whether it was sent.
- **Texts:** a text from someone with an open ticket is added to that ticket. A text from anyone else follows your setting — **Do nothing** (default), **Ask** if they want a request opened (YES / NO), **Text back the form link**, or **Open a ticket automatically**. STOP / START / HELP work exactly as before, and your team's own phones are never treated as customers.
- **Email:** turn on **Read our email account for ticket replies** to add customer email replies (subject contains [T-####]) to their ticket. Uses the email account AI-Prowler already sends from (needs IMAP; Outlook-only setups can't be read). Your other mail stays unread.
- Update your Twilio A2P campaign description to mention service-request updates before turning on automatic texts.

### Picking addresses, watchers and customer updates

- **Address book:** as you type an email on a new ticket (or a name under Watchers), the app suggests addresses from your team, **your own** saved contacts (on a server each person's saved contacts stay private to them), your Jobs app customers and past ticket contacts. Pick one and the name and phone fill in. **Assign to** is a list of your team (you are marked *(me)*) — pick a person and tap **Assign**; tickets show the person's name. Whoever assigns a ticket — this app, the board or Claude — the server stores that person's user account, so the ticket shows under their **My tickets**; a name that isn't on the team is refused ("no team member named …"). *(Fixed 2026-12-12: tickets assigned on a phone by typing a name didn't appear under My tickets; tickets saved that way are corrected automatically the first time My tickets is opened.)*
- **Board:** drag a card to another column to move the ticket. **On a phone, press and hold the card for a moment until it lifts, then slide it** (a quick swipe still scrolls the board); with a mouse, just drag. The column under your finger is outlined. Dropping an unassigned ticket on **Assigned** asks *"Assign it to you?"* and assigns it to you. *(Fixed 2026-12-12: cards couldn't be dragged on phones.)* The last column, **Closed** (December 2026), is a drop zone: drop a card there to close the ticket (the reason is asked for, as usual, when it wasn't Fixed first). It doesn't list closed tickets — they're on the **Closed** tab — and it only shows for people allowed to close tickets. On a phone the Board scrolls sideways, so swipe left to reach the Closed column.
- **Watchers** (team edition and Solo): people on your side who are emailed whenever the ticket changes state — From → To, the reason, and who did it. Never the person who made the change, and never twice for the same change. The owner, managers and the ticket's assignee can add or remove anyone; everyone else can only **👁 Watch this ticket** / **Stop watching** themselves. Customers and subcontractors never see the list, and a ticket's own customer can't be a watcher.
- **Customer updates:** the customer hears just two short lines — when work is **in progress** and when it's **closed** (with the reopen link) — by email, or text if there's no email. No reasons, notes or other details, and nothing for changes they made themselves. Turn it off in ⚙︎ Settings → **Tell customers (one line) when their request is in progress and when it's closed**.
- By voice: "Add Vicki to ticket 42", "Who's watching 42?", "Take Sam off 42".

### Business features

- **Settings → Team:** queues (members get new tickets round-robin, skipping anyone with PTO or an absence today in the HR apps), assignment rules (first match wins: by keyword, type or customer → a person or a queue) and ticket types. A ticket for a job goes to that job's crew lead.
- **SLA timers** run in business hours on your Jobs app working days: P1 reply in 1 hour and fixed the same day; P2 4 hours / 2 days; P3 1 day / 5 days; P4 3 days. On Hold pauses the clock. The assignee is warned at 75%, told when it's overdue, and the owner and managers are told at twice the target.
- **Morning digest** of overdue, due-today and unassigned tickets (7am by default), emailed to the owner and managers — or, in Solo, to your alert email.
- **Auto-close:** a customer ticket marked **Fixed** closes by itself after **3 days** with no word from the customer (any reply from them starts the 3 days again). Change the number in ⚙︎ Settings, or set **0** to never auto-close. The history shows it was closed by *system*, and the customer can still reopen it from their status link for 7 days. Your own and internal tickets are never auto-closed.
- **Status links** stop working 30 days after a ticket is closed. A request-form code is good for 10 minutes — the customer taps **Send a new code** if it runs out.

### Data and backups (Settings → Data, owner)

- **Export:** Excel, CSV, a full export (with photos) that moves to another Service Desk, and a one-ticket PDF. Exports are copies — editing them never changes your tickets.
- **Import:** CSV, Excel (with column names like Subject / Status / Priority / Requester / Phone, as other help desks export) or a full export. It always checks the file first; a real import takes a backup, sends no alerts, and can be undone for 7 days.
- **Backups:** daily at 2am by default (hourly or weekly if you prefer), verified, with 14 daily / 8 weekly / 12 monthly copies kept and an optional second copy to a drive, NAS or synced folder. Restore everything or a single ticket; a safety backup is taken first. Two failed backups in a row email you.
- Everything lives in **C:\Users\you\.ai-prowler\tickets_database** — the database, one folder per ticket (ticket.json plus its photos and documents), exports, imports and backups.

### With Claude, Muse or Grok

Ask in plain language — "File a ticket: Mrs. Lopez says the front windows are streaky", "What tickets do I have?", "Triage the tickets", "Tell the customer on 42 we'll be there Thursday", "Schedule a redo for 42 next Tuesday", "How did support go this week?". Claude previews customer messages before sending, and asks before closing, merging, importing or restoring. Every change Claude makes is recorded as made by Claude and approved by you.

Tools: create_ticket, get_ticket, list_tickets, my_tickets, update_ticket, assign_ticket, set_ticket_state, add_ticket_note, reply_to_customer, create_job_from_ticket, search_tickets, ticket_summary, triage_inbox, apply_triage, link_ticket, merge_tickets, manage_ticket_queues, manage_ticket_rules, ticket_report, export_tickets, import_tickets, tickets_backup_now, backup_tickets_database, list_tickets_backups, tickets_backup_settings, restore_tickets_database, get_ticket_updates, tickets_settings, ticket_watchers, voice_calls, get_call_transcript.

### Take service calls by phone (2026-11-27)

Your Twilio number can answer calls as well as texts. Set it up in AI-Prowler → Service Desk → **📞 Phone**.

**What callers get.** Every call starts by saying it's recorded and transcribed (Florida and other all-party-consent states need this), and tells the caller they can say "person" or press 0, and — if you allow messages — press 1 to leave one. Then, depending on what you choose for **When someone calls**:

- **Off** — AI-Prowler doesn't answer; Twilio does whatever it did before.
- **Take messages only** — the caller leaves a voicemail. AI-Prowler transcribes it on this PC (Whisper — the audio never goes to Twilio's transcription and is deleted from Twilio once it's here), works out what it's about and who should have it, opens a ticket **assigned to that person**, and texts them a one-line summary with the ticket number.
- **AI assistant answers** — the assistant talks with the caller using your Agent API Key. It can file a ticket (it reads the request back first and only files on a "yes"), add a note to the caller's open ticket, read a status (after texting the caller a 6-digit code), transfer to a person in your transfer hours (outside them it files a call-back ticket), take a message, and — if you've set phone prices — quote and book.

**Who gets a voicemail.**
- *Personal install:* every message goes to you — the ticket is yours and the text goes to **My mobile for text alerts** (⚙ General). There are no topics to set up.
- *Server:* fill in the **Topics** table (at least 10 — ten common ones are filled in for you). Each topic has an **Employee** and a **Backup** from your team. Untick **On** to switch a topic off — the AI stops using it and those messages go to the Default. The message goes to the topic's employee; if they're marked away, the backup; if the topic is off, has no one ("— nobody: use the Default —"), or the AI can't tell what the message is about, it goes to the **Default — no topic matched, goes to** person (or queue) — never the owner unless you pick yourself. Call-back requests from the AI assistant go to the Default too. Choose an **Urgent copy** person too: urgent messages (a leak, damage, safety) are texted to them as well and they're added as a watcher. A topic's Employee, Backup and the Default don't need a mobile number (without one they just get the ticket, no text); the **Urgent copy** person does — add it in the team list first.
- **Text the person a message or call-back goes to** (both installs) — on by default; it sends one text per ticket. Untick it if you'd rather just see the ticket in the Service Desk with no text. A mobile number shared by two team records gets only one text.
- **Checking the AI's routing.** Each phone ticket gets an internal note, "🧭 AI routing: …". On a server, the text also ends with the same tag in brackets. **TOPIC MATCH: Billing and payments** means the AI matched a topic. **DEFAULT: …** means the ticket went to the Default person, and says why: no topic fit, the AI picked a name that isn't one of your topics that's switched on, nobody was free for the topic, the AI couldn't read the message, there was no transcript, or it was a call-back request. Lots of DEFAULTs for one kind of message usually means you should add that topic or improve its "Listen for" words. The Calls list shows these calls as "Voicemail (Default — no topic)".

**Prices on the phone.** Pick how firm to be: *Firm* (list price only), *Offer plan discounts* (one-time vs. recurring plan prices; any other offer is passed to you), or *Counteroffers* (it can come down a few steps, never below your floor price). The prices are always worked out by AI-Prowler from your services, never made up by the AI. A booking made on the phone is created as **Pending Approval** for you to confirm. The texts that go with it (the status link, a code, your terms) are sent in the background, so a slow text can never hold up the call — Twilio ends a call with "an application error has occurred" if AI-Prowler takes more than 15 seconds to answer.

**The address comes first (2026-12).** Before the assistant offers any time it asks where the visit is — the street and the ZIP code (a caller can also type the ZIP on the keypad). A returning customer is just asked to confirm the address on file. The address is read back ("That's 12 Oak St, ZIP 3 2 1 6 8. Is that right?") and checked against the same service area as the booking page. **Outside the area**, no time is offered: the caller hears that someone will call them back, and a **"Call back … (outside service area)"** ticket goes to your Default person with the address and the distance. **Inside it**, the times come with the days you're already working nearby first ("We'll already be working near you then, so I have…"), using **Group visits within N miles** from Web forms. If the caller asks for a particular day, that day still comes first. The address is saved on the customer and on the booking, so the crew has it.

**Dates.** The phone and online assistants know today's date and understand named days — "next Monday", "the 14th", "a week from Friday" — across your whole booking horizon (21 days unless you changed **How far ahead**).

**Assistant's voice.** Pick how the assistant sounds: Joanna (warm woman, the default), Salli (soft woman), Kendra, Ruth, Matthew or Joey (Amazon Polly Neural voices, played by Twilio — no Amazon account needed; Twilio bills them on your Twilio balance by the characters spoken, about 1 cent for a greeting and roughly 3–5 cents for a typical call, plus Twilio's usual per-minute call charge), or Twilio's cheaper but robotic basic man or woman. To hear one, click **📞 Call me to hear it** (one short call), or play the voices free on the Text-to-Speech page in the Twilio Console. The same voice is used for natural-voice calls.

**When an employee calls (server).** If the caller's number is a team member's mobile (from the team list), the assistant greets them by name — after the recording notice — and asks whether they want to file an internal ticket for another employee. On "yes" it asks who it's for, confirms the name, and records their message. The message becomes an **internal ticket assigned to that employee**, and the employee who called is added as a **watcher**, so they get an email at every change of state (they need an email address on their team record). When Service Desk ⚙ General → **New tickets also alert by text (SMS)** is on, **both** get a text: the assigned employee gets the summary and a link, and the caller gets "your ticket for … is filed". When it's off, nobody is texted and they see it in the app. On "no" the call carries on as usual (they can still say "person" or press 0 at any time).

**Greet everyone the same** (checkbox under the greeting). Ticked, every caller hears your one greeting with its recording notice, and a caller AI-Prowler knows — a customer, or on a server an employee — hears it with their name in front ("Hi David. …"). Only the greeting changes: employees are still asked about an internal ticket, and customers still get the assistant as usual. Unticked, employees get their own shorter greeting.

**House rules.** Plain-English rules the assistant must follow — "Don't book anything over two stories; make a call-back ticket instead."

**🧪 Try it — customer / 🧪 Try it — employee.** A pretend call: type what a caller would say and see what the assistant would answer and do, with your real settings. *Customer:* pick a **Pretend caller** (a new caller, or one of your customers to see how a returning customer is treated). *Employee (server):* pick the team member to **Pretend to be** — you hear their greeting by name and walk through the internal ticket: yes → who it's for → confirm → type the message, and it shows the internal ticket it would file, who it would be assigned to and who it would text. Answer "no" and it carries on as a normal call. The employee steps are fixed, so they use no AI credit. Nothing is saved, booked or texted — it only uses a little AI credit. There is no practice mode for real calls: the phone is either on or off.

**Test my phone setup** lists what's ready and what's missing (Twilio account, the public address, the transfer number, the AI, Whisper, who gets messages) and shows the address to paste into Twilio: your number → Voice → *A call comes in* → Webhook, HTTP POST, `https://<your address>/voice-webhook`. It places no call.

**Natural voice** (optional — hover the **ⓘ** next to the checkbox for the full help). It uses Twilio ConversationRelay: callers can talk over the assistant to interrupt it, replies start sooner, and speech is understood better, so the call feels like talking to a person. With it off, the assistant uses Twilio's standard voice — it listens, then speaks, and callers have to wait for it to finish. It's used for **customers and employees** alike.

- **When to use it:** if your callers are mostly customers booking or asking questions, it's worth it. If most calls are short messages, the standard voice does the job for less.
- **Turn it on in Twilio first.** Twilio Console → **Voice** → **Settings** → **Privacy & Security** → tick *"I understand use of these features is subject to the Predictive and Generative AI/ML Features Addendum"* → **Save**. Until you do, Twilio refuses it (error **95250** in the Twilio debugger) and AI-Prowler falls back to the standard voice, so callers are never cut off. The Phone tab's status line reminds you of this while Natural voice is ticked.
- **What it costs (Twilio prices, Dec 2026 — check Twilio for today's):** natural voice is about **$0.07 a minute**; the standard voice is about **$0.02 for each 15 seconds** the assistant listens; both add the inbound call (about $0.0085/min for a local number). A typical 4-minute call is roughly 20–28¢ standard vs about 31¢ natural — **4–12¢ more per call**, or about $4–12 a month at 100 calls. Your AI (Agent API Key) cost is the same either way.

**Seeing calls.** In the Service Desk app, **📞 Calls** lists every call and voicemail — what happened, the ticket, the topic, a one-line summary — and opens the word-for-word transcript. The owner and managers see every call; other staff see calls on tickets they can see. The transcript is also on the ticket as an internal note. Ask Claude "who called today?" or "read me the transcript of that voicemail" (tools voice_calls and get_call_transcript). Transcripts are kept for the days you set (365 by default). A caller who says they don't want to be recorded is handled without keeping their words.

**Installing.** The AI-Prowler installer installs the voicemail transcriber (faster-whisper) for you. The in-app update doesn't install Python packages, so if you updated in place, the 📞 AI Phone tab shows **"Whisper not installed"** with an **Install Whisper** button under *Transcripts and recordings*. Click it and say Yes. It downloads up to about 100 MB and takes a few minutes; you can keep working. The first voicemail after that downloads the speech model (about 150 MB for "Base"). Without Whisper, voicemails still open a ticket, marked "not transcribed", with the recording attached.

### Online booking (v9.6.1)

The customer page (**/book**, also **/support/new**) can offer up to four choices. Turn them on in AI-Prowler → Service Desk → **🌐 Web forms**. With one choice the page goes straight to it. Every choice asks for a phone number, and each one shows a line under its name saying what it's for:

| Choice | What the customer sees under it | Use it for |
|---|---|---|
| 📅 **Book a service** | Pick a service and an open time — booked online in a minute. | Services with a set length you're happy to have booked straight into your schedule |
| 🛒 **Shop products** | Equipment and parts we sell — see photos and specs, order and pay online, shipped to you. | Products you sell and ship |
| ✨ **Get a quote** (was "Request a new service") | Not sure what you need, a bigger job, or no time that suits you? Tell us and we'll call to quote and schedule it. | Anything that needs a conversation first — it lands in the Jobs app as a **Requested** job with no date |
| 🛠 **Report a problem** | Something not right after a visit, or with something you bought from us. | Complaints and call-backs about past work |

**Services and products are kept apart.** Book a service and Get a quote list your **services**; your **products** are in the Shop. If the Shop is switched off, products can still be asked for in Get a quote (listed under Products). Only the Shop takes money, through your own Stripe or Square account.

**Where Book a service gets its open times:** they're worked out fresh every time the page loads, so a cancelled or moved job frees its time at once. On a **server** they come only from the Jobs app (its jobs, Working Days and hours). On a **personal install** you choose under Web forms → Calendar & openings → **Open times come from:** — the Jobs app calendar (always), plus your Google Calendar busy times if you tick it (as of its last sync). The same open times are used by the booking page, the phone assistant and the chat.

**Who gets web requests (server, 2026-12).** Web forms has its own **routing** table, separate from the phone's topics: a **Default** person (or queue) plus one line for each choice — Book a visit, New service request, Report a problem and Buy a product — each pointing at an employee. It's filled in once from your phone settings (Scheduling, New service or quote, Complaint or redo, Billing and payments) and after that the two are independent, so changing the phone doesn't change the web, or the other way round. Each web ticket gets an internal **"🧭 Routing: …"** note saying who it went to and why.

- **Shop products (2026-11-02):** each product is a card with its main photo (tap the small photos to switch), the price, **shipping & handling** (or "free shipping"), a short description and a **Specs** list the customer can open. **🛒 Add to cart** puts it in the customer's cart; at check-out they see how many of each, the total and the **shipping address**, then a code to confirm.
  - **Photos and specs:** Web forms → Services offered online → **Details…** on the product's row. Add up to **4 photos** (any phone photo works — it's resized, and location data is removed), remove one, or pick the main one. Write specs one per line, like `Storage: 0.5 TB SSD` — the part before the colon shows in bold.
  - **What can be bought:** a product (Type = **Product**) that is ticked **Online** and has a **Base Price** in the Jobs app → Database → **Services & Pricing**. A product with no price still shows in the Shop as "Price on request" with an **Ask about it** button, which opens Get a quote with the product's name filled in. Up to 20 at a time.
  - **Shipping & handling:** set per product in Web forms → Services offered online → **Ship & handling $**. This is the amount for **one** item and is charged for each one ordered (2 ordered = twice the amount). 0 means free shipping. Services can't have it.
  - **Sales tax:** the Jobs app's **Tax Rate**, on the items plus shipping. This is the same calculation every invoice uses.
  - **What you get:** in the Jobs app, an order job ("Order: …", status **Requested**, no date, so it is never routed) and an **Unpaid** invoice for the total. You also get a ticket in the Service Desk app with the details and the ship-to address.
  - **🛒 Shopping cart (2026-11-24):** each product card has **🛒 Add to cart**. Customers can add several products (tapping again adds one more), and a cart bar shows how many items and the total. **View cart & check out** lists every product with its photo, a **how many** box (1 to 20 of each) and **✕** to remove it, then the total, one shipping address and the code. The cart is kept in the customer's browser, so it's still there if they reload the page. The whole cart becomes **one** order: one job ("Order: <first product> + N more"), one Unpaid invoice and one ticket listing every product. Up to 20 different products per cart.
  - **Paying straight away:** with payment keys set, the last button says **💳 Place order & pay**. After the code, the customer goes straight to the Stripe or Square card page for the whole cart, and comes back to their order page after paying.
  - **Paying later:** the customer's order page has a **💳 Pay now** button. Each tap makes a fresh checkout for the amount still owed on the invoice, using the Stripe or Square keys in **Settings → Small Business → Online Payment Links**. After paying, the customer comes back to their order page. When the money arrives, mark the invoice **Paid** in the Jobs app. The order page then shows **✅ Paid** and you ship it. AI-Prowler doesn't learn about the payment by itself.
  - **No payment keys?** Orders are still taken. The customer is told you'll send the invoice, and Web forms shows an orange reminder.

- **Book a service:** the customer picks a service and an arrival window (plus backups), confirms with a code, and the booking lands in the app's **📅 To approve**. It works out open windows from the Jobs app's Working Days and hours, the jobs already booked, lunch, travel buffer, lead time, how far ahead, a daily limit, extra openings and closed days, and your service area (ZIP codes and/or miles).
- **Service area and grouping visits (2026-12):** as soon as the customer has typed the address, the page checks it against your service area (Web forms → **Service area ZIP codes** and/or **within N miles** of your Start/End Address). Outside the area, no times are shown — the page says so and offers **ask us to call you** instead. Inside it, the days you already have a visit within **Group visits: offer days we're already within N miles** (default **10**) come first under **★ We're already in your area these days**, then **Other open times** in date order — so a customer in Daytona is steered to the day your crew is already in Daytona, but can still pick any open time. Set it to **0** to turn grouping off. Distances are straight-line, from the jobs' addresses in the Jobs app (booked jobs, and bookings still waiting for approval).
- **Don't take bookings?** A business that doesn't book visits online (it only sells products, or quotes every job) unticks **📅 Book a service** under **Choices on the page**. The customer page then has no booking, and **Approving bookings** says *"Online booking is off"* — its settings then only apply to visits your staff book for customers with the app's **+**. Turn staff booking off too and the section says *"Booking is off"* and is greyed out. The phone assistant follows the same switch: with **Book a service** off it can still quote prices, but an agreed quote becomes a request for you to schedule, never a booking. A service contract or support plan you sell can be listed as a **Product** instead.
- **Approving:** by default every booking waits for you (on a server, for managers too). You can **Approve**, **Suggest another time** (the customer accepts, picks another or asks for a call) or **Decline**. Or choose **Pre-approve** (instant booking within limits you set: returning customers, certain services, days ahead, per day) or **Confirm automatically**. Undecided bookings remind you at 48 h and free the time at 72 h.
- **For a caller:** the app's **+ → Customer request → Book a visit** makes the same booking for someone who phoned (Web forms → Employee-facing form).
- **Services and products (2026-11-02):** Web forms → **Services offered online** lists everything in the Jobs app's **Services & Pricing**. For each one: **Online** (on the page or not — the "N of M shown on the page" line updates as you tick), **Type** and **Price shown** (none / from / exact).
  - **Type = Service** — customers can **book a time** for it ("Book a service") and ask for it ("Request a new service").
  - **Type = Product** — something you sell (a part, a device). Customers can **buy it** ("Buy a product", when it has a price) or **ask for it** in "Request a new service" (listed under **Products**), but it is **never offered for booking** — there's no time slot; you follow up. The server refuses a booking for a product even if one is sent to it directly.
  - **Outdoor** (services only) — tick it for weather-dependent work (windows, pressure washing, roofs…). The booking agent then checks tomorrow's weather for those visits and offers the customer a new time if rain or high wind is likely; the visit stays unless they accept. Leave it off for indoor work. Every service starts **off**, so each business turns on only what applies to it. The whole check is switched on or off for the business in **🤖 Agent → "Check the weather for outdoor services"**. A product can't be Outdoor (switching a service to Product clears the tick).
  - The old **Takes (min)** column is gone from this list. Services keep their saved length (60 minutes for new ones), which the booking times still use.
- **Page look:** your logo, background and button colour (Web forms → Page look) — used on the booking, request and status pages. Next to **Icon** and **Background** you see a small preview of the picture and its file name, so you can tell which one is in use. **Background** can be **Plain (light grey)**, **A colour**, **A picture**, or **A banner on top** — the picture across the top of the page with your colour filling the background below it. The form always stays on white cards, so it's easy to read.
- **Changes show at once:** anything you change here (services offered online, choices, page look, prices) is used by the customer pages straight away — no restart, which matters on a server where many people use it. A page that's already open shows the change after a refresh (**Ctrl+Shift+R** on a PC).
- **Your business name** on the customer pages, replies and texts is the **Business Name** in the Jobs app → Database → Settings (your own name only if that's blank).
- **The request page vs a request's status page:** the welcome line, the choices and the services show on the **request page** — the **Customer requests** link (`/support/new` or `/book`). A customer's **status page** (`/support/t/…`, the link in their emails and texts) shows just that one request and its messages, with a **➕ Make another request** link back to the request page.
- **Share & embed:** **Preview in browser** shows the page exactly as customers see it. Then **Copy link**, **Copy button HTML** (a "Book online" button for your website) or **Copy embed HTML** (the whole page inside one of your website's pages).
  - **Pre-select (optional)** — a list of everything ticked **Online** in Services offered online, shown as *Name (CODE) · Service* or *· Product*. Pick one to make a shortcut straight to it: a **service** opens Book a service with it already chosen, so the customer goes straight to the open times; a **product** opens the Shop scrolled to it and highlighted — nothing goes in the cart until the customer taps its **Add to cart**, and the copied button says **Shop now**. **None** gives the general page. Pick another item and copy again for a separate shortcut for each. Use it for a "Book pressure washing" button on that page of your website, a Facebook post about one product, a spring email for gutter cleaning, a QR code on a flyer or truck sign, or your Google Business Profile's booking link. If an item is taken offline after you picked it, the box says so before you copy.
  - **Allowed websites (for the embed)** — the websites where the embed may show, as many as you like, separated by commas (e.g. *mybusiness.com, www.mybusiness.com, shop.mybusiness.com*). On any other website the embed box shows up blank. The link and the button work everywhere and need nothing here. The list can be changed only in AI-Prowler on this PC.
- **Waitlist:** with it on, a customer with a booking can tap **Tell me if an earlier time opens**. When one opens, the first one waiting has it held for them (2 hours by default) and is told; taking it waits for your OK (or follows your approval setting). Not taken → it passes to the next person.
- **Reminders:** the day before each confirmed visit (5 pm by default), and optionally the morning of it, by email, text or both. Text falls back to email when texting isn't set up.

### The customer chat ("Ask the AI assistant")

The customer pages have an **Ask the AI assistant** box — on the main page and on each request form — answered by your assistant (for example *Lexy*). It answers to the page it sits on. Set it up in AI-Prowler → Service Desk → **🤖 Agent** → **Customer chat — who may ask, and what it answers** (it needs the Agent API Key):

- **Who can ask** — *Anyone - no check*; *Verified visitors - code first* (a 6-digit code by text or email, then they can ask for a day); or *Ticket holders only* (only on a request's own status page).
- **Chat style** (December 2026):
  - **Just answer - short and factual** — a few sentences, only what was asked, sticking to the page it's on.
  - **Helpful sales assistant** — fuller, friendly answers that point out the benefits that fit the question and end with one next step (book, shop, get a quote, call or text). It also reads the **"Sales"** sections of your AI context file. It still uses only your facts: it never invents features, prices or discounts, never pressures, and always says it's an AI if asked.
  - Request status pages and the phone assistant always just answer.
- **The chat may answer about services** / **about products** — what it may talk about (your services and products come from Services offered online, with their prices).
- **Questions per visitor per hour** (0 = no limit).
- **AI context file (optional)** — a .txt or .md file on this PC with extra business information the chat reads: FAQs, policies, service details, what you sell and what you don't. Headings that start with **"Sales"** (like `## Sales pitch` or `## Sales - why choose us`) are read **only** in the Helpful sales assistant style. Keep it to facts — the chat repeats what it says — and say plainly what you don't offer (*"We sell the server and the software; we don't do on-site quotes"*) so the chat doesn't offer it. **Choose file…** picks it; **Clear** removes it. Edits to the file are used on the next question.

### Your business Google Calendar (personal installs)

AI-Prowler never connects to Google itself. Instead, Claude, Muse or Grok — with its own Google Calendar connector — keeps your business calendar in step: its busy times block bookings, and confirmed bookings are written to it as "Job: <service> — <first name>". Pending bookings are never written. (Outlook calendars aren't supported yet.)

1. Web forms → **Calendar & openings** → **Open times come from:** tick **Google Calendar** as well as the Jobs app calendar, and type the calendar's name. To use several Google calendars (say, yours and a crew calendar), separate the names with commas — busy times on any of them block a slot; bookings are written to the first one.
2. Sync now with **📋 Copy sync prompt** (paste it into Claude, Muse or Grok), or say "sync my calendar". **⏱ Create scheduled sync** adds an hourly 7:00–19:00 task to the Autonomous AI Task Queue (its AI needs the Google Calendar connector).
3. Safety: if the calendar hasn't synced for 4 hours (you can change it), every booking waits for your approval until it does — the morning digest says so. A calendar event that lands on a booked visit opens a **Calendar clash** ticket; nothing is moved for you. Events that couldn't be written are tried again next sync.

On a server Google Calendar isn't used at all: the Jobs app's schedule, extra openings and closed days are the whole picture.

Tools: calendar_sync_busy, calendar_pending_events, calendar_mark_synced, calendar_sync_status, review_booking.

### The 🤖 Agent

Service Desk has an AI assistant that can triage tickets, answer customers, handle bookings and more. It is one of four agents — see **§28 AI Agents** for all of them, how they run, what they may and may never do, and their tools.

---

## 28. AI Agents (v9.6.1)

AI-Prowler has **four AI agents**. They are one assistant — the same name, photo, AI runner, working hours and monthly budget — working four areas, each with its own on/off switch, its own practice mode and its own steps:

| Agent | Works on | Where you review it | Its database |
|---|---|---|---|
| **🎫 Service Desk agent** | Tickets | Service Desk app → 🤖 Agent | the tickets database |
| **📅 Booking & scheduling agent** | Online bookings and the schedule | Service Desk app → 🤖 Agent (and 📅 To approve) | the tickets database |
| **🧰 Jobs agent** (with its **🗺 Route flow**) | Quotes, jobs, invoices, payment reminders, routes | Jobs app → 🤖 Agent (also in Service Desk's 🤖 tab) | its own: `~/.ai-prowler/agent_database/agent.db` |
| **👥 HR agent** | HR Admin and HR Portal | HR Admin → 🤖 Agent (the owner also sees them in Service Desk's 🤖 tab) | its own, inside the HR data folder: `<HR data folder>\agent\hr_agent.db` |

### 28.1 How every agent works

1. **Something happens** — a ticket arrives, a booking waits, a quote goes quiet, a licence is about to expire. A timer (every few minutes; every 15 minutes for HR) puts the item in the agent's **queue**.
2. **The AI reads a context pack** — only the facts it needs for that one item, plus the actions it may use at that step. It never browses your data on its own.
3. **It proposes actions** (a reply, a note, a date, a reminder…), each with a one-line reason and how sure it is.
4. **AI-Prowler — not the AI — decides what happens** to each action, from your settings:
   - **Off** — that step is skipped.
   - **Suggest** (the default for almost every step) — the action waits in the 🤖 Agent tab until a person taps **✅ Approve**, **✏️ Edit** (change the text, then approve) or **✖ Reject**.
   - **Auto** — done straight away, unless a safety rule holds it for a person (it is less than 60 % sure, a message breaks a rule, it's a risky action, or the step's own checks fail).
   - **Practice mode** (each agent has its own switch, **on** for a new agent) — the agent works every step that isn't Off but only **shows** what it would have done, with 👍 / 👎 for you to judge it. Nothing is changed and nothing is sent. Turn it off once you trust it.
   - Notes, flags and saved recommendations change nothing, so they are recorded even on Suggest.
5. **Everything is logged** — who approved what, when, and what the agent said and why.

**Diagrams.** Each agent's settings show a diagram of its flow, coloured by your choices: **green = Auto**, **amber = Suggest (waits for your OK)**, **purple dashed ring = practice mode**, **grey = Off**. Hover (or long-press) a step to read what it does. The diagram redraws as you change a setting.

**The assistant is never presented as a person.** It always signs as a named *virtual assistant* (e.g. "— Sam (virtual assistant), Blue Wave Window Cleaning") and says so if asked.

### 28.2 Running the agents — chat or on their own

Choose the runner in AI-Prowler → 🏢 Small Business → Service Desk Agent & settings → 🤖 Agent (or Service Desk app → ⚙︎ Settings → 🤖 Agent). With Service Desk off, choose it in 🧰 Jobs App Agent & settings instead. Each agent has its own section on the Small Business tab: Service Desk + Booking under the Service Desk links, 🧰 Jobs under the Jobs App link, 👥 HR under the HR apps (server).

**An agent needs a saved API key.** With none it doesn't run, and there's no AI answering customers or employees: the four apps work as they did before the agents, in the apps and in a chat with the normal tools. The owner pays for the API credits on a server.

| Runner | How it runs | Service Desk / Booking / Jobs | HR |
|---|---|---|---|
| **Claude API key** | On its own, when work arrives | ✅ | ✅ |
| **Grok bot** (xAI API key) | On its own | ✅ | ✅ |

Keys go in Task Queue → **Auth**. A runner that works on its own:
- works only in the agent's **hours** (default: any time) and stops for the month at the **monthly budget** (default $20, shared by all four agents);
- waits a moment (90 s by default) so a burst of messages is handled together, up to 10 items a run;
- retries an item that failed up to 3 times, then shows it as failed. **▶ Run now** (owner) in any 🤖 Agent tab retries failures and starts a run straight away;
- shows in its 🤖 tab what it spent this month.

The morning digest includes a line for each agent that has something waiting (for HR: counts only). When the agents' suggestions are the only thing to report, you get one email about them, not one every morning; the next comes when a new suggestion arrives. A suggestion goes away by itself after 7 days, or when its ticket is closed (except an idea to save what was learned from that ticket). *(Fixed 2026-12-26: the same suggestions were emailed every morning, and still counted after they had gone from the 🤖 Agent list.)*

### 28.3 🎫 The Service Desk agent (tickets)

Turn on in Service Desk → ⚙︎ Settings → 🤖 Agent (**Agent on**). Its steps:

| Step | What it does |
|---|---|
| **Intake** | Reads each new ticket, sets type and priority, flags duplicates, notes what's missing. On a team it also picks who the ticket goes to (Solo: every ticket stays yours). It never lowers a priority, and a person sees every P1 first. |
| **First reply** | Writes the first message to the customer: what we understood, what happens next, and the link to follow their request. |
| **Resolution help** | Searches past fixed tickets and saved learnings, then leaves an **internal** note with the likely cause and fix. It may suggest a re-do job, which always needs a person's OK. |
| **Follow-through** | Spots tickets going quiet — a customer waiting, On Hold past its date, a question after Fixed — and nudges whoever has it or drafts a check-in. |
| **Learn** | When a ticket closes with a fix, suggests a learning. A person always accepts or rejects it. |

Always held for a person, even on Auto: merges, re-do jobs, learnings, anything on a P1 or private ticket, and anything it is less than 60 % sure of.

**Its identity:** name (optional), label (*Virtual assistant*, *AI assistant* or *Digital assistant* — always shown), photo, and the sign-off after its name (blank = your business name).

### 28.4 📅 The Booking & scheduling agent

The **Booking & scheduling** section of the same 🤖 Agent settings (needs the Service Desk agent on). Its own on/off and practice switch.

| Step | What it does |
|---|---|
| **Check** | Address found and in your service area, duplicate bookings, the customer's history, anything missing — as one internal note with flags. |
| **Decide** | For each booking in 📅 To approve: recommends Approve (their time or a backup), Suggest a better time (near that day's other jobs) or Decline, and the crew. You see "🤖 suggests…" on the card with one tap to use it. |
| **Offer times** | For requests with no date, offers the customer 1–3 good open times on their request page. |
| **Answer** | Answers customers' questions about their visit, files details like a gate code or pets on the job, and turns "can you come earlier?" into an offer. |
| **Keep on track** | Chases unanswered suggestions, reminds approvers before a booking is released, offers freed-up times to the waitlist, and (if on) checks tomorrow's weather for outdoor services — offering a new time if rain (60 %+) or wind (25 mph+) is forecast. The visit stays unless the customer accepts. |
| **Learn** | Compares real time on site with the service's "Takes" minutes and proposes an update once there's a pattern; proposes customer notes like "prefers mornings". A person always decides. |

**Confirming bookings itself** happens only if you tick **Let the agent confirm bookings**, with Decide on Auto and practice off — and only when every check passes: the time is still open and is the customer's own choice or backup, your instant-booking limits allow it, the address is in your area, nothing was flagged, it is at least 80 % sure, and it is under its daily limit (5 by default). Otherwise you confirm.

### 28.5 🧰 The Jobs agent and 🗺 Route flow

Turn it on in AI-Prowler → 🏢 Small Business → **🧰 Jobs App Agent & settings** (its own section, right under the Jobs App link), or in the Jobs app → **🤖 Agent** tab → ⚙️ settings. It keeps its own database, so it works even with Service Desk off. In that case the section also has its own **Which AI runs it**, because the Service Desk Agent tab isn't there; that choice is shared by every agent. Two diagrams, each with **its own on/off and practice switch**:

- **Jobs flow** — switched by **Jobs agent on** and **Practice mode for jobs**. *Quotes* (a friendly follow-up when a quote is still open after a few days; the job from an approved quote) · *Schedule* (suggests a date for an unscheduled job, next to that day's other jobs) · *Prep the day* (tomorrow: a missing address, bad weather for outdoor work, an overfull day) · *On site* (a job running long, a crew still clocked in) · *Close out* (drafts the invoice from the job's price; sends the receipt after you mark it paid) · *Get paid* (reminders at 7, 14 and 30 days — the last one firmer — then a note to call) · *Repeat & win back* (the next visit for recurring customers; a "time for your next service?" note to quiet customers) · *Learn* (a new usual job time once 5+ timed jobs show it).
- **Route flow** — switched by **Route flow on** and **Practice mode for routes** (separate from the jobs switches, so you can run routes in practice while jobs are live, or the other way round). *Sort the week* (on Fridays, which day each flexible job goes on — it shows up in 🗓️ Plan Week) · *Schedule the week* · *Route* (each day, or the whole week) · *Send routes* (crews get tomorrow's route at 6 pm) · *Re-plan the day* (after a cancellation).

The section header shows both switches as saved, e.g. *(jobs on · routes on — practice mode)* or *(jobs off · routes off)*; it updates as soon as you press Save. The Jobs app's 🤖 Agent tab shows the same two at the top. Likewise the **🤖 Service Desk Agent & settings** header shows, next to *(enabled)*, the Service Desk agent's own switch — *🤖 agent off*, *🤖 agent on — practice mode* or *🤖 agent on* — and, when it's on, *📅 booking …* for Booking & scheduling.

Everything starts on **Suggest**. Its suggestions (ids like **J12**) wait in the Jobs app's 🤖 Agent tab and in Service Desk's 🤖 tab. It **never** moves a fixed-time job or anything today, takes or records a payment, marks anything paid, changes a price, time or mileage entry, deletes or cancels anything, or messages a customer who opted out. Amounts in its messages always come from the invoice or quote. It may send invoices itself only if you tick **Let the agent send invoices** (with Close out on Auto and practice off) — and only its own unchanged drafts, under your amount and daily limits.

### 28.6 👥 The HR agent

For the HR apps (HR Admin + HR Portal — AI-Prowler Server only). It **watches deadlines, prepares paperwork and drafts answers — people make every decision about a person.** It has **no** action to hire, reject, score or rank a candidate, discipline, terminate, change pay or a time-off balance, edit or delete a time entry, verify a document, change anyone's access, or delete anything.

**Turning it on.** At the server PC: AI-Prowler → 🏢 Small Business → **👥 HR Agent & settings** (its own section, under the HR Admin and HR Portal links). HR Admin → **🤖 Agent** shows the same settings and diagram (read-only from the app, like every server setting). It starts **off**, in **practice mode**, with every step on Suggest except *Time clock* (Auto — it only leaves notes).

**It runs only on a key you control.** HR data is never sent to a chat AI (Claude.ai, Muse, Grok.com): the HR agent runs only with a **Claude API key** or the **Grok bot** (xAI API key). (The Claude subscription/CLI runner is for personal installs, and the HR apps run on a server.) If the runner is set to Chat, the HR agent doesn't run and its 🤖 tab says why. Its queue is never handed to `desk_agent_next`, so a chat can't see it.

**What the AI is never given** (enforced in code — it receives only an allow-list of fields): ID numbers (SSN, licence numbers), date of birth, home address, phone, email, pay rate, bank or direct-deposit details, emergency contacts, medical notes, photos, PINs, protected traits, the text of a sensitive message, and — unless you choose otherwise — the text of an incident report. It sees things like first and last name, title, department, manager, status, start date, work state and whether they're hourly.

| Step | What it does | Default |
|---|---|---|
| **Recruit** | Drafts an acknowledgement to new applicants, reminds HR about candidates waiting 5+ days, drafts interview-time emails. Never scores, ranks, rejects or advances anyone. | Suggest |
| **Onboard** | Watches each new hire's checklist (I-9 by the 3rd business day, W-4, state new-hire report, direct deposit, handbook acknowledgement, training), says what's missing and drafts the nudge. A person always verifies documents. | Suggest |
| **Time off** | For each time-off request, shift swap or schedule change: checks the balance, notice, blackout dates, who else in the team is off and (with the Jobs app) booked jobs, then **recommends** approve / deny / ask with the reason. Denials are always a person. | Suggest |
| **Time clock** | Flags missed clock-outs, someone still clocked in late, and hourly (non-exempt) staff heading for overtime (36 h a week by default). Notes only — never edits a time entry. | Auto |
| **Docs & training** | Licences, certifications and work authorization expiring (warnings at 60 / 30 / 7 days), training past due. Drafts the reminder and the HR task. | Suggest |
| **Questions** | Drafts answers to HR Portal messages **from your handbook and policies only**. Anything sensitive — harassment, injury, medical, leave, pay disputes, resignations and similar — is never shown to the AI; a person answers it (the agent can send only the standard *"HR has your message and a person will get back to you"*). | Suggest |
| **Incidents** | Makes sure every incident report is acknowledged and assigned to HR within a business day and tracks its deadlines. Never investigates and never contacts anyone named in a report. | Suggest |
| **Offboard** | After HR starts a termination: your state's final-pay deadline, equipment to return, access to turn off (a person does it), COBRA and other notices — as HR tasks and drafts. | Suggest |
| **Learn** | Weekly: questions the handbook doesn't answer, steps that are always late — as suggestions for HR. Never changes a policy. | Suggest |

**Your three HR choices:**
1. **Let the agent approve time off** (off by default). Only with Time off on Auto and practice off, and only when *every* check holds: paid time off or sick days (never unpaid, FMLA, jury duty, bereavement or "other"), the balance covers it, at most the **max days** (2), at least the **notice days** (14; sick days are exempt), no blackout date, no more than the **people off a day** limit (1) in their team, no booked jobs for them, nothing flagged on them, and under the **approvals a day** limit (5). Everything else stays a recommendation.
2. **Who reviews:** *the owner and HR Admin users* (default), or *…and managers, for their own team's time off and swaps* — managers then see only time off, swaps and schedule changes for people they manage, never documents, incidents or offboarding, and never their own requests.
3. **Incident reports:** *Type only* (default — the AI learns a report arrived, its type and dates, never what it says) or *Read the report* (so it can judge urgency and deadlines).

**Messages to employees** go only between the hours you set (8 am–6 pm weekdays by default), never twice about the same thing within 2 days, never to a former employee (HR writes to them), and never to an anonymous report. Each is signed by the assistant and says how to reach a person.

**In the HR Portal (what employees see).**
- **Answers in Messages** — the assistant's answers arrive in the employee's **Messages**, marked *🤖 HR's virtual assistant* and signed with its name.
- **🙋 Talk to a person** — on every answer from the assistant. One tap hands the message to HR: it goes back to the top of HR Admin → Messages marked **🙋 WANTS A PERSON**, HR is emailed (without the message text), and the assistant never answers that message again. When HR replies, the employee sees HR's answer, with the assistant's earlier answer kept above it.
- **Help → Ask HR's assistant** — the Help page's quick answers stay instant. When the assistant is answering questions (HR agent on, practice mode off, *Questions* on Suggest or Auto, and a key-based runner), each quick answer also offers **📨 Ask HR's assistant**. The question becomes the employee's own message; the assistant drafts the answer from your handbook and policies, and it arrives in Messages — after HR checks it if *Questions* is on Suggest. A sensitive question (harassment, injury, medical, pay disputes, resignations and similar) is never sent to the AI: it goes straight to HR as 🙋, and the employee is told a person will answer.

**In HR Admin.** Messages shows **❓ HELP QUESTION**, **🙋 WANTS A PERSON** and *🤖 Assistant replied* tags. On **Time & Attendance**, each pending time-off and schedule-change request shows the assistant's recommendation (*🤖 suggests approve — 3 days left, nobody else off*). It is a recommendation only; HR still taps Approve or Deny.

**Reviewing.** HR Admin → **🤖 Agent** shows its status, what waits for your OK (✅ Approve · ✏️ Edit · ✖ Reject), practice results (👍 / 👎), **▶ Run now**, and the settings with the employee-flow diagram (Candidate → Hired → Onboarding → Active ⇄ On leave → Offboarding → Former). Suggestions have ids like **H7**.

**Backups.** The HR agent's database lives in the HR data folder (`agent\hr_agent.db`), so HR permissions cover it and every HR backup includes it.

### 28.7 Agent tools for Claude, Muse or Grok

| Tool | What it does | Who |
|---|---|---|
| `desk_agent_review` | Lists what waits for a person (or practice results) and approves, edits, rejects or rates them. `kind` filters ticket / booking / job / route. | Owner, manager |
| `desk_agent_status` | On/off, runner, queue size and how many suggestions wait — for Service Desk, Booking and the Jobs agent. | Owner, manager |
| `desk_agent_run_now` | Starts the self-running agent now (and the Jobs agent, if on); retries failures. | Owner |
| `jobs_agent` | The Jobs agent: `status`, `list`, `practice`, `approve` / `edit` / `reject` / `up` / `down` (ids like `J12`), `run_now`, `settings`, `set`, `flow`. | Owner, manager (settings: owner) |
| `hr_agent` | The HR agent from a chat — **counts only**: `status` (on/off, runner, how many waiting) and `run_now`. Reviewing happens in HR Admin; HR details never go to a chat. Server only, with the HR apps on. | Owner |
| `review_booking` | Bookings waiting in 📅 To approve: `list`, `windows`, `approve`, `suggest`, `decline`. | Owner (managers on a server, if allowed) |
| `calendar_sync_busy` | Calendar sync step 1: the busy times read from your one business Google Calendar. | Owner, personal installs |
| `calendar_pending_events` | Step 2: confirmed bookings to add, change or delete on that calendar. | Owner, personal installs |
| `calendar_mark_synced` | Step 3: reports the Google event ids (or errors) back. | Owner, personal installs |
| `calendar_sync_status` | Last sync, stale warning, waiting items, clashes and the sync prompt. | Personal installs |

By voice: *"Run the AI-Prowler agent"*, *"What is the agent waiting on?"*, *"Approve jobs agent suggestion J12"*, *"Is the HR agent on?"*, *"Run the HR agent now"*, *"Any bookings to approve?"*, *"Sync my calendar"*. Claude, Muse or Grok reads an item back and approves only after a clear yes.

**Rules every agent keeps** (none of these can be switched off): no money handling — it never takes or records a payment or marks anything paid; it never changes prices or settings; never deletes or cancels; never edits mileage or time entries; never messages a customer who opted out; a phone number is always required on customer forms; no Google Calendar on a server; and on a server, managers approve by default.


---

## 29. Estimator — Estimates, Measuring and Bids

### What it is

The Estimator is AI-Prowler's estimating office. It prices jobs two ways:

- **Quick quotes** for services — pressure washing, house washing and other per-job services, priced from your price book in a few questions.
- **Plan-based estimates** — give it a plan set (PDF or CAD), set the scale, and it measures lengths, areas and counts, counts symbols, and turns the quantities into a priced estimate and a bid.

Your prices live in a **price book** you control. The Estimator applies your sales tax, overhead, profit and minimum charge, keeps drafts and sent bids apart, watches deadlines, and learns from finished jobs by comparing what you bid with what the job really cost. You can work three ways: ask your AI in chat, use the **🏗 Estimator tab** on the desktop, or open the **Estimator web app** in a browser.

### Turning it on

The Estimator has a switch, like AI-Prowler's other features: **Setup AI-Prowler → Estimator**, or the switch at the top of the 🏗 Estimator tab. While it is off, the tab's sections fold up and nothing you saved is lost. Setup and saves on the desktop are the owner's job; the rest of the team works in the web app or through the AI, with the access described under *Who can do what* below.

### The 🏗 Estimator tab

The tab is the Estimator's control panel. From top to bottom:

- **🧭 Estimator setup** — on/off, what is installed, the setup checklist, and the practice project.
- **🏢 Company and pricing** — name, phone, license, sales tax, overhead, profit, minimum charge.
- **🏗 Trades** — which construction trades the Estimator measures.
- **🤖 AI agents and budget** — which AI runs each agent, its backup, and the daily and monthly budget.
- **🧑‍💼 Director** — review limit, quick-send limit, follow-ups, the daily briefing, and the watcher.
- **📦 Modules** — every installed trade and service, its version, and how it is priced.
- **💾 Data and backups** — where the Estimator database lives, **⏰ Back up automatically** (daily, weekly or monthly) with when the last one was made, **Back up now** and **♻️ Restore a backup…**.
- **🔧 CAD and tools** — whether DXF reading, the DWG converter and OCR are ready on this PC.
- **📱 Phone and web app** — the web app's address, and who can sign in.
- **❓ Help** — things to ask your AI, and a button that opens this guide.

### First run — the setup wizard

The first time the Estimator is turned on, run the setup wizard from the tab's checklist. It has ten steps, and they can be done in any order, skipped, and finished later:

1. **Company profile** — name, address, phone, license number.
2. **Services and trades you offer** — only those modules and agents are turned on.
3. **Sales tax** — your rate, and what it applies to.
4. **Labor rates** — crew types and hourly rates.
5. **Overhead, profit and minimum charge** — your markups.
6. **Review sample prices and set your own** — the Estimator starts with sample prices, clearly marked. A first real bid can't go out on unreviewed sample prices: review them, set your own, or confirm the samples are fine to use.
7. **Bid template and terms** — how your bids look, and the terms that go on them.
8. **Team and approvals** — who can do what (four roles: owner, manager, staff and field crew — see *Who can do what*), and the dollar limits for a second check and quick-send.
9. **AI connection check** — confirms your AI is connected and answering.
10. **Try a sample quote** — a practice run, end to end.

Only the owner runs setup. The tab's checklist always shows what is done, what was skipped, and what is left.

### The practice project

On the tab, **Make a practice project** creates a ready-made roof and house-wash estimate to try things on. It stays out of your job history, and **Delete the practice project** removes it in one click. It is the safest way to learn the flow — or to show someone else how it works — before touching a real bid.

### Estimating by chat

Most day-to-day work is just asking. For example:

- "Quote a pressure wash for the Garcia house: 1,800 sq ft driveway and patio"
- "Replace the roof on 2,000 sq ft, 5/12 pitch, architectural shingles"
- "Bid the Miller plans: framing, drywall and a new roof (has plans)"
- "Show me the practice estimate"
- "What's waiting for review?"
- "The Garcia roof is done: it really cost $8,600. How did that compare?"
- "Export the Miller estimate to Excel"

Ask "how do I use the Estimator?" and your AI will read the Estimator's own instructions and walk you through it.

### Working inside a project

Pick a project in the Estimator web app and you stay in it. The left menu turns into that project's own steps: **Project home, Plans & drawings, Trade by trade, Measure, Plan quantities, Plan symbol check, Estimate, Quotes** and **Reports**. Every one of them opens this project's page, never a list of all projects. A yellow number says how many measurements or symbols still wait for you. A step you can't use yet (no plans uploaded, or your role doesn't have it) isn't shown.

- **To leave the project:** press **Quick estimate, Jobs board, Dashboard** or **All projects** at the top of the menu, or the **✕** beside the project's name.
- **Company tools** (Price Book, Symbol Library, Agents, Settings) and **Help** open without closing the project. **← Back to** *project name* at the top takes you back to the page you were on.
- **On a phone** the project's name and **✕ Close project** are at the top of the page, and the steps are under **☰**.

**Looking at drawings.** **Plans & drawings** shows every sheet, and every drawing AI-Prowler made, as a picture, grouped by trade. Press a trade to see only its sheets, or type a sheet number or word to find one. Click a picture and the drawing opens over the page: zoom with the wheel, a pinch or **+ / −**, drag to move, and go to another one with **◀ ▶**, the arrow keys, or the pictures at its side. **✕ Close**, Esc or the browser's Back button puts you back where you were. **📏 Measure on it** and **⚙ Views and scales** open that sheet's own pages. **🔍 Look at a drawing** in the left menu opens the same viewer from any page of the project. A sheet marked *older* belongs to plans that a newer upload replaced.

The files themselves (upload, read again, delete) are on **Project home**, under *Plans and documents*.

### Plans and measuring

Give the Estimator a plan set — PDF pages, a DXF drawing, or a DWG (with the converter below) — and set the scale once. It then measures lengths, areas and counts sheet by sheet. Symbols (doors, windows, fixtures, devices) can be counted with AI help: the AI proposes, you confirm, and small crops of the plans are sent to your AI provider to identify them. **Measure from plans (takeoff)** checks the finished measurements before they are priced. When revised plans arrive, the Estimator re-measures the changed sheets instead of starting over. Quantities from the measurements flow straight into the estimate, so the bid and the drawings always agree.

**Seeing what a measurement covers (2026-12).** On the Measure page, click a measurement card from an **AI Auto Measure** run — Slab, Footer, Forms, a footer section — and the plan lights up the outline it measured. Areas you drew yourself light up too: **added** areas in green and **taken-away** areas (a rat ledge, a cut-out) in red, drawn on top so you can check them. When the AI read the size from written dimensions and there's no drawn edge to outline (common on plans with dotted or dashed edges), the card says so instead — use **▭ Area** to draw the outline if you want to see it. Closing the review clears the highlight.

**📏 Distance (2026-12).** On the Measure page and in the drawing viewer, press **📏 Distance**, click a start point, then an end point: the real distance shows at the cursor, also when the line is sloped. On a profile each direction uses its own scale. Nothing is saved or priced, so use it to check a number. Esc stops it.

### Bringing in a takeoff from Bluebeam, PlanSwift or zzTakeoff

If a takeoff was already done in another program, you don't have to measure it again. Open the plan set on the **Plans** screen and click **📥 Import a takeoff…**:

- **Bluebeam:** if the plan PDF was saved from Bluebeam with its measurements, click **Read Bluebeam markups in this PDF…**. Areas, lengths and counts are read straight from the PDF. Clouds, notes and other markups that aren't measurements are skipped.
- **PlanSwift, zzTakeoff, or Bluebeam's Markups list:** export the takeoff as CSV or Excel, choose the file and click **Read the export…**. If the column names aren't recognized, pick which column is the item name and which is the quantity (unit and page are optional).

Before anything is saved you see what will come in: each item's quantity, the sheet it goes on, and the trade question it fills. A match marked **guess** is worth a look. For a name that isn't matched yet, pick its trade and question, or leave it out, then click **Check again with my matches**. Click **Import … as proposed** to bring them in.

Imported measurements come in as **proposed**, so nothing is priced until someone approves them on the Measure screen (**📏 Review the takeoff**). Names you matched are remembered, so the next import from the same program matches them on its own. You can also ask Claude: *"import the Bluebeam takeoff in plan set 12 into the estimate"* (the `takeoff_import` tool).

**What a PlanSwift, zzTakeoff or Bluebeam export needs.** Any CSV or Excel export with an item name and a quantity works. The usual columns are found by name:
- **PlanSwift** (Export by Page): Page, Digitizer Item, Qty, Units.
- **Bluebeam** (Markups list → Summary → CSV): Subject, Label, Page Label, Measurement, or separate Length / Area / Count columns. A row's **Label** (the material, e.g. *Tile 1*) is used when it has one, otherwise the **Subject**.
- **zzTakeoff** (Reports → Export): Name, Qty, Unit.

A title or date above the header row is fine. **Total** and **Subtotal** rows are left out, and so is a group row whose quantity is the sum of the rows under it, so nothing is counted twice. The preview's **rows left out — why** list says which rows were skipped and why. A page named like *A-101 First Floor* goes on sheet A-101.

### Slope and roof pitch on a measurement

Plans are drawn from above, so a roof plane, ramp or sloped ceiling measures smaller than it really is. On the Measure screen, open a length or area measurement, click **Correct…**, and give its **Slope / pitch**: a roof pitch like **6/12**, an angle like **26.6°**, **flat**, or **none** to take it off. The row then shows both, for example *1,800 sq ft plan → 2,012 sq ft at 6/12*, and the true amount along the slope is what gets priced.

**Roofing works a little differently**, because the roofing trade already multiplies the roof area seen from above by its **Roof pitch** answer. Roof-area measurements keep their plan area. When **every** roof plane has its pitch, their combined pitch replaces the Roof pitch answer (planes at different pitches are averaged by area), so the slope is never counted twice. If any plane has no pitch yet, the Roof pitch answer is used.

When **🤖 AI Auto Measure/Count** reads a roof plan that prints its pitch (the *6/12* in its triangle), the proposed roof area comes with that pitch. Check it with the rest before approving. You can also ask Claude: *"set measurement 42 to a 6/12 pitch"*.

### The takeoff report (to hand to a customer, GC or crew)

Open **Reports → 📏 Measurements report**, pick the project, and find the **📄 Takeoff report** card. It gives:
- a **scope summary** at the top;
- the approved totals;
- every approved measurement by trade and sheet, with its quantity, its slope and the true amount along it, where it came from (measured on the plans, typed in, read by the AI, or imported from Bluebeam / PlanSwift / zzTakeoff), and who approved it and when;
- a small picture of the plan area with the measurement drawn on it in red (up to 400 pictures; past that the report says some were left out).

The **scope summary** is drafted for you from the approved totals, for example *"Shed slab - Concrete: 400 sq ft slab area, 80 lf footing; Roofing: 300 sq ft …"*. Edit it to read the way you'd say it before exporting. **Draft it again** starts over from the totals.

Choose **PDF with pictures**, **Excel** (a Summary, a Check and a Measurements sheet), **CSV**, or **Web page**, then click **⬇ Export the takeoff report**. The file downloads and a copy stays in the Estimator's exports folder. Measurements still waiting for approval are left out unless you tick **Include ones not approved yet**, and then they're marked *not approved*. Making the PDF needs Microsoft Edge or Google Chrome on the PC; without one you get the web page, ready to print.

**🔎 Check before you rely on this.** Above the report card is a list of what still needs a person: plan sheets that aren't here, things to look at on the drawing, what isn't in the takeoff, and measurements that are waiting, need measuring again or have no price line. Click an item to see it on the drawing.

- **It isn't a problem?** Press **It's OK…**, say why if you like, and press **✅ Mark OK**. **All … are OK…** does a whole group.
- **Marked OK** at the bottom keeps who, when and why. **↩ Check it again** puts one back.
- An OK stays when the plans are read again and the same thing is found. If the finding changes (708 ft became 690 ft), it comes back.
- The report prints what's still open and what was marked OK, and the Excel file has it on a **Check** sheet. Untick **Print what to check, and what's marked OK** to leave it out.
- Notes about your own prices (samples still in use, an estimate that doesn't use the latest approved quantities) are only on your screen. They're never printed.
- Owners and others who can change estimates can mark items OK. It doesn't change the estimate, so it works on a sent one too.

You can also ask the AI: *"make the takeoff report for the Smith shed and write a better scope summary"*. It drafts the summary from the measurements, shows it to you, then exports the report.

### Masonry (brick, stone and block)

**Masonry** is a construction trade like Roofing or Siding. Pick the work: a **block wall (CMU)**, **brick veneer**, **manufactured stone**, **natural thin stone**, or **repointing** old brick (tuckpointing). The main question is the **wall face area**, meaning length × height of the masonry, less big openings. It works out the blocks (1.125 per sq ft), the bricks (6.86 per sq ft), the mortar bags, the ties and flashing for brick, the lath and scratch coat for stone, and the labor. You can add a footing for a new block wall, stone corner pieces, steel lintels over openings, scaffolding for walls over 6 ft, tearing off the old siding, a permit and inspections.

- The starting prices are samples. Put your own yard's prices in the **Price Book**.
- A garden or privacy **block wall** is still priced under **Fencing**, which asks for the length and height.
- With plans, the AI auto-run reads the elevations. It finds the faces drawn as brick, stone or block, their printed widths and heights, each outside corner and the windows and doors in them, and the app adds them up. A stone wainscot counts only its own height. As with every trade, you approve what it proposes.
- The inspection review checks veneer ties, flashing, weep holes, lintels, adhered-stone lath and the block wall's footing.

### Asphalt Paving (driveways and parking lots)

**Asphalt Paving** prices asphalt by the square foot. Pick the work: **new paving**, **tear out and repave**, an **overlay** (resurfacing over the old asphalt) or **sealcoat**. Give the **paved area**, and for paving the **asphalt thickness** (2 in for a driveway, 3 in or more for a lot) and the **stone base depth**. It works out the tons of hot mix and stone, the grading, the paving crew, tack coat for an overlay and milling if you choose it. You can add **cracks to fill** and **line striping** in linear feet, a permit and inspections.

- The starting prices are samples. Put your plant's price per ton and your crew rates in the **Price Book**.
- A concrete driveway is still **Concrete**, and pavers are still **Landscaping**. Say "asphalt" or "blacktop" and the Director picks Asphalt Paving.
- With a site plan, the AI auto-run splits the asphalt into rectangles and reads their printed sizes, and counts the parking lines. The app adds them up. Cracks aren't on a plan, so you enter those yourself.
- The inspection review checks a parking lot's accessible spaces (how many, how wide, how flat) and the permit for a driveway apron onto the road.

### Excavation and Sitework

**Excavation and Sitework** prices earthwork. Give what applies: **dirt to dig out** (cubic yards in the ground: length × width × depth in feet ÷ 27), **rock** to break out, whether to **haul the dirt away** (dug dirt swells about 25%, so the haul is priced on the loose yards), **fill** to bring in and compact (20% more is ordered), **fine grading**, **land clearing**, **trenching** and **silt fence**. One machine mobilization is added whenever there's machine work. With a grading plan, the AI auto-run reads the digs, fills, graded areas, trenches and silt fence by their printed sizes, and the app works out the yards. The inspection review checks the 811 utility locate, trench protection at 5 ft, the grade falling away from the house, fill under footings and the stormwater permit for an acre or more.

### Structural Steel

**Structural Steel** prices beams and columns by the ton. Give the total length of the beams and their weight per foot (the second number of the size: a W10x26 weighs 26 lb per foot), the same for the columns, the base plates, any metal deck, fireproofing, crane days, a permit and inspections. The tons are split into steel, shop fabrication and erection.

- With a framing plan or beam schedule, the AI auto-run lists each member and its size, and the app works out the weight from the sizes. That goes in as **Steel weight measured from the plans**, which is used instead of the typed lengths and weights. A tube or pipe needs its weight printed in the schedule.
- Sizes and connections always come from the engineer's drawings. This trade prices them, it doesn't size them.

### Civil Construction (Drainage and Utilities)

**Civil Construction** prices underground pipe work: **storm drain** (concrete, or plastic HDPE / PP, 8 to 60 in, and box culvert), **wastewater** (6 to 12 in) and **water mains** (4 to 16 in), with the inlets, manholes, headwalls, wyes and bends, plastic drain basins, valves, hydrants, fittings and tie-ins on them. It works out the digging, bedding, backfill, hauling, pipe crew days and machines from the pipe, its size and the **average trench depth**. You can add rock, select backfill, pavement to put back, silt fence, inlet protection, traffic control, staking, a permit and inspections.

- The starting prices are samples. Put your own in the **Price Book** before you send a price.
- **From plans:** on **Measure**, pick Civil and press **🤖 AI Auto Measure/Count**, then choose every sheet or only the open one. AI-Prowler reads the length, size and material written on each pipe (*127 LF OF 12" HDPE*) and counts the structures, each one once even when it's drawn on two sheets. This runs on your own computer and uses no AI credits. With AI measuring on, the AI looks only at the notes that weren't read for sure.
- **It checks itself.** On profile sheets each line's pipes are added up and held against its stations, and the structures against their numbers (S1, S2, ...). What doesn't agree is marked ⚠ on the measurement and listed on the report's check list (see *The takeoff report*).
- **Not counted:** valves, hydrants, bends and tees on **water plans** are only symbols. Count them with **✳ Add symbol** or type them in. Grease traps are pointed out, not priced.
- **Manholes** are priced each, up to about 8 ft deep. Allow more for deeper ones.
- Quantities can only come from the sheets you uploaded. When a set says *3 OF 6* and others are missing, the check list says so.

### Working together on one estimate

- **Who's here.** A sheet page shows who else has the same project open and which sheet they're on, for example *👥 maria and ed are on A-101*. It updates every 20 seconds.
- **Comments on a sheet.** Under the drawing, **💬 Comments** lists the open comments. Write one, click **📍 Pick a spot…**, then click the drawing to pin it there. Leave the spot out to comment on the whole sheet. Pins show as numbered tags on the drawing, and a comment added or resolved by someone else appears on your screen within a second or two. Owners, managers and staff can **✓ Resolve** them.
- **Changes by the team.** On the project page, **🔔 Changes by the team** lists what people and the AI changed, in plain words and without prices. **What changed since I left?** sums up what other people did since you last asked. With the Reviewer agent turned on in 🤖 AI agents, the AI writes the summary. Otherwise AI-Prowler writes a short one itself.

**Looking at plans only.** Some people only need to look at plans and leave comments, such as an architect, a site super or a customer's project manager. Give them a field-crew account: they sign in to the Estimator and can open any project's sheets, zoom, see who else is there and pin comments. Estimates show job totals but never costs or margins, and creating, editing, approving, sending and settings are all closed to them — the server refuses those requests even if typed in by hand.

### Company assemblies (your own priced recipes)

Each trade is an assembly already: its questions and the lines it prices. **Company assemblies** are your own on top of those, for jobs you price again and again, like a *10×12 pressure-treated deck*, an *AC pad*, a *bathroom floor* or *painting a bedroom*.

Open **Price Book → 🧩 Company assemblies**. Each assembly has:
- **Inputs**: what it asks, like a length, a count, a choice (pressure-treated or composite) or a yes/no. Each input has a default. A number can be filled **from the takeoff**: give it the trade question (for example `flooring.area_sqft`) and the estimate's approved measurements fill it in.
- **Lines**: each one is an item from your price book with a quantity worked out from the inputs, for example `length_ft * width_ft`. A line can have waste and an "only when" rule, for example only when *stairs* is yes.
- **Options**: named sets of answers, like *Good: PT* and *Best: composite with stairs*.

**Starter kits.** Ten ready-made assemblies cover roofing, concrete, flooring, painting and HVAC jobs (leak repair, ridge cap, AC pad, sidewalk, bathroom LVP, garage floor coating, bedroom paint, doors and trim, thermostat, a new duct run). Click **Look** to see one priced, and **Copy…** to make it yours, then change it to fit how you work.

**Making or changing one.** Click **＋ New assembly…** or **Edit…**. The assembly opens as text. **Check and save…** checks it the same way the built-in trades are checked: every price must be in your price book and in the right unit, every formula may only use the inputs, and it must price with its defaults. It then shows what it costs with the default answers and asks before saving. Each save is a new version, and estimates that used an older version keep their lines. **Archive…** stops offering it.

**Using one on an estimate.** On the estimate page, open **🧩 Add a company assembly**, pick it, and fill in only the boxes you want to change. A box left empty uses the option you picked, then the takeoff for measured inputs, then the default. **Price it…** shows every line with its cost and where each answer came from. **Add these lines** puts them on the estimate under your own lines. Adding the same assembly again replaces its earlier lines, so nothing is counted twice.

**With the AI.** Ask *"draft an assembly for a bathroom exhaust fan install"*. The AI looks at your price book items for it, drafts the inputs and lines, and shows you the priced draft. You say yes before it's saved. If it needs a price you don't have yet, it asks you to add that price first.

### Fixing sheet names and scales

**A sheet read wrong.** On the plan set's sheet list, click **✏️** on the row to fix the sheet number, title or discipline. Your fix is kept if the plans are read again.

**Scale from a dimension.** On a sheet's page, next to **📏 Calibrate…**, click **🎯 From a dimension…**, then click a written dimension in that view (a dimension line with its number, e.g. *24'-0"*). The Estimator measures the line, works out the scale, and checks it against the other dimensions on the sheet. It asks before saving, and it warns you if the other dimensions disagree (a dimension marked *NTS*, or a drawing that isn't to scale). Longer dimensions give a better scale.

**Naming the sheets.** Each sheet gets its name from its title block. On **Plans & drawings**, **🏷 Name the sheets** reads the ones without a name again (no AI credits), shows what it read, and renames the ones you tick. Two sheets with the same number are pointed out until it's fixed.

**Reading the scales.** **📏 Read the scales** on Plans & drawings finds the scale printed with each drawing, shows them, and sets the ones you tick. Profiles and cross sections often have two scales (*HORIZONTAL/VERTICAL = 20'/2'*). Both are used, so a line drawn on a profile gives its true length.

### Count all like this, and keyboard shortcuts

**Count all like this.** On the Measure screen, right-click a symbol on the plan (or pick one in the **Symbols** tab) and choose **🔁 Count all like this — this sheet** or **— all sheets**. The Estimator looks for the same shape and tells you how many more it found before adding them. The new ones come in **to check**, and **✅ Check them now** opens Reviews with the best matches first. There, **✓ Approve all at or above 80%** approves the sure ones in one step (it asks first; change the percent as you like), and you check the rest by eye. This works on PDF and image plans. On a CAD drawing every block is counted already.

**Layer badges.** The **Layers** tab shows how many items each layer has, plus a yellow **to check** badge when some of its symbols still need a person.

**Keyboard shortcuts** (Measure screen; not while you're typing in a box):

| Key | Does |
| --- | --- |
| S | Select |
| P | Pan |
| Z | Zoom window |
| L | 📏 Length |
| A | ⬠ Area |
| R | ▭ Rectangle |
| K | 📐 Calibrate |
| Y | ✳ Add symbol |
| C | Count all like the picked symbol, on this sheet |
| F | Fit the sheet |
| Enter | Finish the shape you're drawing |
| Esc | Cancel the shape (or close a menu) |
| + / − / 0 | Zoom in / out / fit (with the plan clicked first) |

Hover over a tool button to see its key.

### Drawings made from a project

Open a project → **Plans and documents**. Under your uploaded plans, **Drawings made from this project** lists every drawing AI-Prowler made for it — for example the electrical **wiring drawing** and its **schematic**, and the **AI design** sheets — so you don't have to dig back through Measure to find them. Each row has:

- **👁 View** — opens the drawing in the browser.
- **⬇ DXF** — the CAD file, for AutoCAD or any DXF viewer.
- **⬇ PDF** — a 17×11 PDF of the same drawing, ready to print or email. It's made the first time you ask (the button shows **⏳ Making PDF…**) and kept after that. Making it needs Microsoft Edge or Google Chrome on the PC; without one the DXF still downloads.

On a personal install a copy of each drawing is also saved automatically in the project's folder, next to its uploaded plans and pictures: `…\Estimator\projects\estimate_0012\drawings\` (the page shows the exact folder). The DXF is saved as soon as the drawing is made; the PDF the first time you download it.

**AI design sheet names.** An AI design for grinding and preparing an existing slab (for new flooring, coatings and the like) is titled **D-101 CONCRETE GRINDING & PREP PLAN**, and its notes say the only removal is the grinding dust (vacuumed and disposed of). The **DEMOLITION PLAN** title is kept for real tear-out work. The Flooring trade reads either sheet.

### Service jobs: measure it on the satellite map

For a service (pressure washing, windows, landscaping and the like), **⚡ Quick estimate** and the project page have **✨ AI design: describe the job** instead of a plan upload. Construction trades keep their plans and drawings as they were.

1. Press **🛰 Satellite map**, type the job's address and press **Find**.
2. **🖍 Highlight a walk**: set the width (5 ft to start with) and drag along it, or click point by point. **⬛ Outline an area**: click its corners. **✂ Leave out** takes a part off again. Two fingers, **+** and **−** or the mouse wheel zoom, **✋ Move** moves the map; the tools and buttons keep their size. Not all tools in view? Swipe them sideways, or tap **›**. The square feet count along at the bottom, and where two highlights cross, it counts once.
   - **Not sure how wide it is?** Zoom in, press **📐 Measure** and drag across the walk, or click one side and then the other. The length in feet shows beside the line and stays right when you zoom or move. Drag an end to correct it. **🖍 Highlight a walk … ft wide** then sets that width for you. The satellite photo is good to about a foot, so check a narrow walk at the job if the price depends on it. Measuring adds nothing to the estimate and isn't kept with the picture; **↩ Undo** and **🧽 Erase** take a line off.
   - **📍 Count** is for things you count, for example oil stains. Every numbered pin goes into the estimate; **🧽 Erase** takes one off.
3. Press **✅ Use this picture**. The size goes into the estimate's question, and the picture with your highlights stays with the estimate, on its project page under **Pictures of the job**. You can change it there later.
   - **To look at it on a phone:** open the project in the Estimator, tap **🗺 Pictures and maps of the job** and then the picture. Two fingers, a double tap or **+** bring it closer, one finger moves it, and a swipe goes to the next picture. Tap beside it, or **Close**, to go back. Everyone who can open the project can look, field crew too; only the owner, managers and staff can change the highlights.
   - **In the Jobs app:** once the quote is turned into a job, open that job and tap **🗺 Job maps & pictures**. They are the project's own pictures, not copies: change a highlight in the Estimator and the crew sees the new one the next time they open it. The next visits of a repeating job have them too. The button isn't there when the project has no pictures or plans, the Estimator is switched off, the phone is offline, or the job wasn't made from an Estimator quote. All pictures of the project are shown, so remove one the crew shouldn't see. **Trades** (a project with plans): the button opens the plan sheets with every trade's approved measurements drawn on them, each trade in its own color, up to 20 sheets; if nothing was measured from the plans, the sheets themselves. It says **🗺 Job drawings** when there are only sheets. In the Estimator they are under **🗺 Marked-up drawings** on the project's page. Prices are never on them. Keep *Estimator quote Q-…* in the notes of repeating jobs: that is how their next visits find the pictures.
4. Check the answers and press **Price it**. The button says **Pricing…**, and the page scrolls to the price when it's ready. The pictures are saved right after it.

**Changing it later:** change or add a highlight on the project page, then press **Answer the questions and price it**. If the pictures now measure something else than the estimate says, a **Use …** button puts the new size in; nothing changes until you press it and then **Price it**. On an estimate that's approved or sent you can change the highlights too; see below.

### Pictures of the job in the quote

When a job has pictures (**Pictures of the job**), the Director, the quick estimate's price and the quote itself show **📎 Show the customer these pictures in the quote**. Tick the ones the customer should see, for example the satellite map with the sidewalks highlighted. None are ticked by themselves.

- They go on their own page after the quote, **For reference**, with your highlights. Up to 12 in one quote.
- **Tick before you approve**, or later while the quote is still a draft: it's then made again with the same number and price. A quote that was sent stays as the customer has it.
- **By email** they're in the attached PDF. If no PDF could be made, you're told, because many mail programs don't show pictures inside the email itself.
- If you change a picture after the quote was made, the box says so, with **Put the new ones in the quote**.
- From Claude: *"put the job's pictures in the quote"* (`est_director_next` with `quote_pictures`, or `bid_generate` with `pictures`).

### Changing a job that already has a quote

**The size changed.** Change the highlights under **Pictures of the job**. The Director then says what's different, on the project, the estimate, the job and the quote page:

- **🔄 Price it again with the new size…** asks first. On **Yes** the estimate goes back to draft with the new size and price, a quote that wasn't sent yet is voided, and one that was sent is replaced by an updated one. Your other answers stay. Check it and approve it again.
- **Keep the price as it is** leaves everything alone. You're asked again only if the highlights change again.

Until you pick one, the Director doesn't offer to send the old price, and sending it from the quote page warns you first. Once the customer has said yes, the price stays as agreed; for more or different work make a **change order**.

**You voided the quote.** The Director says so and gives two choices: **✏️ Change it and price it again…**, or **📄 Make a new quote at the same price**.

**One more service or trade.** Press **✏️ Edit** at the top of the project (or **➕ Add a service or trade** on the project or estimate page). Under **Services and trades in this quote**, tick everything the quote is for, for example Pressure Washing and Window Cleaning, and press **Save the services and trades**. The Director lists each one that still needs a price. They all go out together in one quote. On an approved or sent estimate it asks before it reopens it, and before it takes off something that has a price.

**Your own picture instead:** press **Ctrl+V** anywhere on the page to paste a screenshot, or **📎 Add picture** or **📷 Camera**. To measure on it, press **🖍 Highlight**, then **📏 Set the size**, and drag along something whose length you know (a parked car is about 15 ft). **📐 Measure** works on it after that. **📍 Count** counts windows with a click on each.

**✨ Run AI design** has the AI read your description and up to 3 pictures and fill in the questions. That's one AI call on your key. What you measured yourself is kept.

**Where the pictures are kept:** in the Estimator's own database, so its backups have them, a new version of the quote gets them, and they go along when you send a project to your server. An estimate keeps up to 20.

**Where the map comes from:** the newest US government aerial photo (USDA, 1 to 2 ft detail, the 48 states), free, with no key. When it was taken is said below the map, usually within the last 3 years, so check the job when you're there. The first picture takes a few seconds; after that, moving and zooming are quick. **🔁 Other photo (slow)** shows one from another time (USGS), which can help when trees or shade hide something. **Google Maps ↗** opens the same place in Google Maps to look at; Google doesn't let apps draw on its map. Only the address (to OpenStreetMap, or the US Census if it doesn't know it) and the area on the screen (to Microsoft's Planetary Computer, which keeps the government's photos, and USGS) leave your PC for this.

### Taking photos with your phone

Wherever the web app asks for a picture — a service job's **Quick estimate** or project page, price-book pictures, and screenshots for an **AI design** — there's a **📷 Camera** button. On a phone it opens the camera straight away (the back camera), and the photo is added as soon as you tap **Use photo**. The usual picker is still there, so you can still choose **Take Photo, Photo Library or Choose File**.

### Versions of a project

When a quote needs changing after it was sent, the Estimator makes a **new version** (v2, v3…) instead of editing the one the customer has. Versions belong together:

- **Projects** shows only the newest version, labelled for example **"v2 · 1 older version"**. Tick **Show older versions** to see them all; an older one is labelled **"v1 · replaced by v2"**.
- **Archive** and **Restore** act on all versions of the project at once — the confirmation says so ("This archives all 2 versions of the project together").
- An older version no longer shows on the Dashboard or under **Needs attention**, even if it still says "sent". Its Director card says it was replaced and has an **Open the newer version (project #N) →** link.

### The Runner

For a guided pass over a plan set, start a **Runner**: it walks the set sheet by sheet, you confirm each measurement as it goes, and nothing is priced until the measurements are reviewed. Reviews are a separate step from measuring — the person who approves can be different from the person who measured, and a **second check** by another person can sign off an approved version. The approver can't second-check their own approval.

### Quotes, approvals and sending

Every estimate is priced from your price book plus your tax and markups. Two Director settings control how bids leave the building (defaults shown; change them on the tab or in the wizard's Team and approvals step):

- **Review limit ($500)** — a standard estimate over this needs a second check before it can be sent.
- **Quick-send limit ($100)** — a quick quote at or under this can be sent with one tap.

**Sending a quick quote from the price.** After **Price it**, if you're allowed to approve the quote, the price has a
**Customer email** box and a **✓ Approve and send** button, so you don't need to open the job page. The Director's line
above the button says exactly what to tick first. While your prices are still the trade's samples, tick **Use the sample
prices anyway**, which lists those prices by name, or follow **Set your prices** to change them in the Price Book. It
still asks **Yes** before anything is emailed. If you can't approve, the line says who can ("Waiting for owner or manager or staff to approve this … estimate"), and **Next: approve and send →** opens the job page for them.

**Bigger quotes (over the review limit).** A quote over the review limit ($500 by default) needs a second look. If
you're an owner, a manager or a staff member, the price shows **✓ Sign off, approve and send**, and the job page shows **✓ Sign off and
approve**: one press signs off the review and approves. **Sign off the review only** is still there if someone else
should approve. Anyone else sees "Waiting for owner or manager or staff to check this … estimate" and a **Next: review and
approve →** link to the job page. The Director's line says what to do. The total, the things to look at and each trade's
reminders are listed under it. A note about your markups has a **Set your markups** link.

**More options.** Some trades (Siding for now) keep the questions most jobs leave alone, such as corners, soffit depth,
house wrap, permit and inspections, under **More options** at the bottom of the form. Open it to change one. It opens by
itself when a saved answer in it isn't the default.

**Good / better / best.** For a service or trade with options (car detailing, carpet cleaning, pressure washing,
window cleaning, and most trades), **➕ Add good / better / best options** sits beside the approve button. It prices
each option and lists them, and the quote shows all of them so the customer can pick. **Use this one** makes that
option the quote's price.

Bids go out by email, as a PDF, or printed. The **Director** watches what happens next: follow-ups on sent bids, reminders when a review is waiting, bids past their valid-until date, and a daily briefing. When a job finishes, record what it really cost — the Estimator compares bid vs. actual and shows where your prices run high or low.

### When the customer says yes — customer first, then the job

A quote you mark won isn't in the Jobs app until you say so. Click **👍 Customer said yes** on the project (or **👍 Won** on the quote), and the Estimator asks, one question at a time:

1. **Do you want to create a job in the Jobs app?** **Not now** leaves the quote won and marked **Won, but not a job yet**; open it later and click **Make it a job in AI-Prowler…**.
2. **The customer.** A job needs a customer first. If the quote's customer is on your customer list, the list opens with them on it. If not, it asks if you want to create the customer: **Yes, create the customer**, or **Pick from my customers**.
3. **The service date**, if you know it. **Yes, create the job** adds a new customer to your list first and then the job, on that customer's record. Nothing is made before this last Yes.

Making an estimate or a quote doesn't create a customer by itself, so people who only asked for a price stay off your customer list.

### Change orders — more work after the customer said yes

Once the customer has said yes, the quote they signed never changes. If they then want more or different work — an extra room, a bigger patio, a change of finish — that work is a **change order**: its own estimate, priced and quoted on its own, that adds to the job the first quote made.

**Before or after yes — pick the right way to change a quote:**

- **Before they've said yes:** open the estimate and click **✏️ Reopen for changes…**. The same estimate goes back to draft; the next approval shows only what changed, and the new quote tells the customer which quote it replaces and what changed. The old one is voided.
- **After they've said yes:** use **➕ Change order…** instead. A won estimate can't be reopened — changes after a yes are always change orders, so the signed quote stays as signed.
- **New version…** is different again: a separate copy (v2) of an approved estimate, leaving the original unchanged.

**Making a change order.** Two ways in, same result:

1. Open the won estimate and click **➕ Change order…**.
2. Or open the job on the **📋 Jobs board** and click **➕ Customer wants more work…**.

Type what the customer wants added or changed (for example “extend the patio 10 ft”) and click **Make the change order…**, then **Yes** when it asks. A new estimate opens, named “… — Change order 1”, with the same customer, address and due date as the first one, and its own Director job to walk it through pricing, approval and sending. The button only shows on a won estimate — if the customer hasn't said yes yet, reopen the estimate instead.

**What the change order looks like.** The estimate page says at the top **➕ Change order 1 to** the first estimate, naming the accepted quote and its total, and “Price only the extra or changed work here.” Price just the extra or changed work in it — nothing from the first quote. The won estimate lists its change orders underneath, so you can see them all in one place. Its quote is headed “Change order 1 to your accepted quote …” and says the price is in addition to that quote; with it, the job comes to the new total — the customer always sees the extra price and the new job total together.

**When the customer accepts.** The same as the first quote: click **👍 Customer said yes**, then **Yes, add it to the job** and **Yes, add it**. This adds it to the job the first quote made — no new job. The job's quote amount goes up by the change order, an Approved quote is made for it, and the accepted quote stays as signed.

**Still more work?** If the customer wants still more after that, make another change order the same way — it becomes Change order 2, then 3, and each one adds to the same job.

### Who can do what

Sign-in uses your normal AI-Prowler accounts. What a person can do in the Estimator comes from their account role. There are four roles:

| Person | In the Estimator they can… |
| --- | --- |
| Owner | Everything, including setup, prices, approvals and data moves |
| Manager | Full access: create and change estimates, measure from plans, review and approve, send bids, settings |
| Staff | Full access, the same as a manager |
| Field crew | Look only — view plans and estimates, with job totals but never costs or margins, and no creating, editing, approving or sending |

Scopes (office, sales, ops, field) are company data-access groups for directories and records — they are not roles, and they never change what someone can do in the Estimator.

On an AI-Prowler Server the same table holds in Lexi, Claude, Grok and Muse (2026-12-27): each person's chat works with that person's role, and what they do is recorded under their name.

### The web app

The Estimator web app runs in a browser — same estimates, plans and reviews as the desktop, nothing to install:

- **On this PC:** `http://localhost:8770/estimator/`
- **On your phone:** open the same address through **Remote Access**. In Server mode, your office network address works too.

Sign in with your AI-Prowler account; the roles above apply exactly the same way. The tab's **📱 Phone and web app** section shows the address for your install.

### CAD and tools

The tab's **🔧 CAD and tools** section shows what this PC can open:

- **DXF drawings** — read directly; support ships with AI-Prowler.
- **DWG drawings** — need the free **ODA File Converter** from the Open Design Alliance (opendesign.com → Guest Files → ODA File Converter). Without it, DWG files can't be opened.
- **Scanned PDF plans** — text is read with **Tesseract OCR**; without it, scanned plans can't be text-read. (Photos of plans can't be uploaded — plans are PDF, DWG or DXF; photos still work for quick service estimates.)

Each line shows ✅ or ❌, so you can see at a glance what to install before a plan set arrives.

### AI agents and budget

Different agents do different jobs — measuring, symbol counting, reviewing, the Director's watching — and each can use a different AI provider and model, with a backup if the first doesn't answer. The tab's **🤖 AI agents and budget** section sets a daily and monthly budget; when the budget runs out, the agents stop instead of spending. Agent API keys are kept with the other keys on the **🏢 Small Business** tab.

**What an estimate costs in AI credits.** Measuring runs mostly on your own computer, so the reviews and the quote text cost the most. An example from December 2026: a 37-sheet drainage project with one trade, using Claude, came to about **$0.40** (measuring $0.02, inspection review $0.17, quote text $0.10, tax review $0.05, reviewer $0.04), plus about **$0.50** the first time that ZIP code's tax rules were looked up. More trades, running a review again, and trades where the AI has to look at pictures of the drawings cost more. **Agents** in the web app lists what each run cost.

### Data and backups

Everything lives in one database file, `estimator.db`, in the Estimator data folder (the tab shows where). **⏰ Back up automatically** (since 2026-12-26) is on and daily unless you change it: a copy is made while AI-Prowler is open, on a personal install and on a server, and one a day is kept for 14 days, one a week for 8 weeks and one a month for 12 months. If one fails, the tab says so and it is tried again every hour. **Back up now** takes a copy on the spot (the newest 30 of these are kept), and the tab lists recent backups. **♻️ Restore a backup…** shows what is in the file, asks, and puts it back; the data it replaces is kept beside it as `estimator.db.before_restore`. Plan files aren't in a backup. To move between a PC and a server, use the Estimator's data export/import ("Pack up my Estimator data to move to the server") — it carries the whole company, prices and history.

### Public bid packages (RFPs, RFQs, invitations to bid)

A public bid — from a city, county, school district, state agency or a company's supplier portal — comes with a pile of documents, forms, addenda and a deadline. A **bid package** keeps all of it with the estimate. Start one from the CRM's **Public bids** tab (**🎯 Go after it** or **🏛 Start bid package**), or ask: *"Start a bid package for the Volusia County window cleaning RFQ, due January 15 at 2 pm."* It gets its own estimate, due two days before the bid.

1. **Documents** — download the solicitation from the official site yourself and add the files (PDF, Word or text). They're sorted by kind: specifications, drawings, bid form, price schedule, site list, addenda, forms, contract. The AI then reads every document (not the drawings) into the package.
2. **Requirements and forms** — a checklist built from the documents: licenses, insurance, bonds, registrations, certifications, experience and every form. Each one is To do, Ready, Needs a signature, Needs a notary, Needs a bond, Needs an insurance certificate, or Not needed. License, insurance and bond items are checked against what the CRM has on file (**🏢 Small Business → 🤝 CRM — Licenses, insurance & bonds**, see **Section 30**).
3. **Questions** — questions for the agency are drafted as the documents are read. You send them yourself, by the questions deadline, the way the solicitation says, and record the answers.
4. **Price schedule** — the agency's own line numbers. Map each line to a trade on the estimate and price it from that trade's total, or type unit prices.
5. **Addenda** — add each addendum when the agency issues it; the documents are read again so the requirements, prices and dates follow it. Acknowledge every one — the package isn't ready until you do.
6. **Bid / no-bid** — record the decision, with a reason for a no-bid.
7. **Fill sheet** — once the estimate is approved, a sheet of everything to write on the agency's bid form: company details, license number, total, every line's unit and extended price, and each addendum acknowledged — plus what only you can do (sign, notarize, bond, submit by the deadline).
8. **Ready?** — the checklist says **ready** only when the documents are complete, the decision is made, the estimate is approved, every addendum is acknowledged, every requirement is met, every form is ready and every price line is priced.
9. **Result** — record that you submitted it, then after the bid opening: won, lost or no award, your price, the winning price and bidder, your rank and the number of bidders (and the tabulation file). A won bid becomes a job with **Make it a job in AI-Prowler…**.

**AI-Prowler never signs in to a bid site, registers you, signs, notarizes or submits a bid** — it tells you what to do and when. Tools: `bid_package_start`, `bid_package_status`, `bid_package_documents`, `bid_package_requirements`, `bid_questions`, `bid_price_schedule`, `bid_addendum_add`, `bid_package_fill`, `bid_package_checklist`, `bid_result_record`.

### Spec check: a new spec or an addendum, and what it does to your price

A new spec revision or an addendum came out after you priced the job? Open the estimate and go to **📄 Spec check** (also in a chat: *"The new spec is in my Bids folder, how does it change estimate 12?"*).

1. **Put each file in its place** (PDF, Word or text, up to 150 MB; documents already in the estimate's bid package are listed by themselves):
   - **1. The spec this estimate was made from** — leave it there when a new one comes out. With only this one, the estimate is checked against the whole spec.
   - **2. The new spec** — add the new version here. Don't have the old one? Leave step 1 empty; the estimate is checked against the whole new spec.
   - **Addenda that came as separate files** — only those. If the addendum is already **inside** the spec, don't add it: changes worked into the text show up in the comparison, and addendum pages bound into the spec are found and checked by themselves.
2. **Compare the specs** — the sentence above the button says exactly what will be compared. AI-Prowler lists what changed in wording, tables and pictures, and checks every addendum instruction: whether it fits the old spec and whether it is in the new one. This part uses no AI and costs nothing. Two different documents are refused.
3. **Check this estimate** — the **Inspector** agent matches each change to your trades and lines. **Also use what AI-Prowler has learned from you** is ticked: your learnings that fit the job (preferences, suppliers, past lessons) go to the Inspector's AI with the estimate, and a 🧠 line shows which one an item used. Untick it to leave them out. Each change is:
   - ⚠ **Different** — you have it, but with another material, size, quantity or method
   - ✗ **Missing** — the spec asks for something you haven't priced
   - ? **Find out** — it may cost something, but the spec doesn't say enough
   - ✓ **Already covered**, or – **another trade's work**
4. **The price** — AI-Prowler prices each suggestion from your own price book and trade rules; the AI never makes up a price. You see each one's effect and the total if you take them all. Items that aren't in that total are counted, so it isn't read as complete.
5. **Add what you agree with** — one click per suggestion. Nothing changes by itself. An approved or sent estimate must be reopened or made a new version first; for one the customer accepted, make a change order.
6. **Another new spec later?** Open **Another new version came out** in step 2 and add it. If everything from the last one is on your estimate, that one moves to step 1 by itself. If not, step 1 stays, so no change is missed. **✓ My estimate now follows …** moves it yourself, and **Other versions** lets you pick any earlier file.
7. **Remember?** — you're asked whether AI-Prowler should remember the spec changes for later chats.

With **one spec and nothing older**, the estimate is checked against what that spec asks for in your trades. Changes the AI didn't answer, and parts of a long spec that weren't checked, are always listed. Read those yourself, and check the official spec and addenda before you send a price.

If the Inspector is off, turn it on in the 🏗 Estimator tab → 🤖 AI agents and budget, or ask in a chat, which needs no API key. The spec check works on personal installs, not on an AI-Prowler Server. Tool: `est_spec_check`.

### License & permit review and tax review

> ⚠️ **AI can make mistakes.** Tax rates, tax rules, inspection reviews and license and permit rules are looked up or checked by AI. Check them before you rely on them: tax with the state's revenue department or your tax adviser, code and permits with the building department, licenses with the licensing agency. The app shows this warning beside each of them, and a short reminder at the bottom of AI-Prowler's Home tab, the Estimator's Dashboard and Lexi's chat. It isn't printed on your customer's quote.

Two checks to run on an estimate before you approve it — ask Claude, Muse or Grok (*"Check the licenses and permits on the Miller estimate"*, *"Is the tax right on this estimate?"*):

- **License & permit review** — for each trade, whether your company may do this work at the job's address (the licenses needed by the state, county and city, and the ones you hold — every state is covered) and whether a permit is needed or the work is exempt, with the reason and the source. It uses the same license and permit rules as the CRM. Places nobody has researched yet show **unknown**. If a trade is done by a licensed subcontractor, record the sub's name and license number — a license you don't hold then no longer blocks approval. The review can also add the permit lines it suggests to the estimate. Tools: `est_compliance_review`, `est_compliance_action`.
- **Tax review** — checks the sales tax collected on each trade against the rules for the job's ZIP code: whether it's right, what should be collected and what doesn't match, and whether it treated the building as residential or nonresidential (and why). Tool: `est_tax_review`.
  - **Any state.** The first time a ZIP code is reviewed, the AI looks up that state's rules on the state's own pages: the rate, who pays on each trade, rented equipment, and what changes when the owner is tax exempt. The rules are kept until January 1, so the next review at that ZIP code needs no new lookup. If a lookup fails, the review still runs on the built-in rules and says why.
  - **Project owner:** pick **Private** or **Tax exempt** (public school, city, county, state, church), or leave it for the review to say. For an exempt owner, tax on materials that go into the building may come out of your cost; ask for the exemption certificate, and check with your tax adviser.
  - It uses the **Tax Collection** agent. Turn it on in the 🏗 Estimator tab → 🤖 AI agents and budget.

These sit alongside the **Inspector's code review** (`est_inspection_review` — each construction trade checked against its code checklist for the ZIP code) and the **materials list** (`est_bom` — what to order per trade, waste included, with the supplier and what's already ordered).

### When something isn't right

- **A DWG file won't open** — the ODA File Converter isn't installed. Check the tab's 🔧 CAD and tools section.
- **A bid won't send and mentions sample prices** — some prices are still samples. Review the price book (wizard step 6) and set your own, or confirm the samples.
- **The web app won't load** — is the Estimator switched on? On a phone, are you connected through Remote Access? The address is `http://localhost:8770/estimator/` on the PC itself.
- **A teammate can't approve** — approving needs the owner, a manager or a staff member. Field crew can't approve. See *Who can do what*.
- **Setup feels unfinished** — the tab's checklist shows exactly which steps are left; any step can be re-run.
- **Two projects with the same name, and archiving one archives both** — they're two versions of one project, and they're archived together. Turn off **Show older versions** to see just the current one.
- **The Director says a project is done but it's still on the Dashboard** — it's probably an older version; open the newer version from its Director card.
- **Clicking a measurement doesn't highlight anything** — the AI read the size from written dimensions and found no drawn edge to outline (dotted plan lines). The measurement is still used; draw it with ▭ Area if you want to see it.
- **⬇ PDF says it needs Edge or Chrome** — install either browser, or use ⬇ DXF.
- **Can't find a wiring drawing or schematic** — Projects → the project → Plans and documents → *Drawings made from this project*.

---

## 30. CRM — Customers, Sales & Marketing

The CRM keeps everything about your customers and the work you're chasing in one place: every text, email, call, job, quote and invoice on one timeline; service requests and follow-ups that don't get forgotten; leads and deals; group messages and marketing plans; your licenses and insurance; where your leads come from; your own **Request-a-bid page**; and **public bids** found for you. Use it in the **CRM app** on your phone or PC, or just ask Claude, Muse or Grok (*"Who needs a follow-up this week?"*, *"Add a lead: Pat Diaz, 386-555-1234, wants a window cleaning quote"*, *"Which lead source gets me the cheapest jobs?"*).

It works in personal and server mode and uses the same customer list as the Jobs app — a customer added in one shows up in the other. **You don't need the Jobs app to use the CRM:** if you don't use the Jobs app, the CRM makes the customer list itself the first time it runs and works the same way.

The CRM, the Jobs app and the Estimator are **separate apps**, each with its own address, sign-in and on/off switch. The CRM only *hands work over*: **🎯 Go after it** and **🏛 Start bid package** start the Estimator's estimate and bid package, and **Start an estimate** opens the Estimator in its own tab. With the Estimator switched off, the CRM never starts work inside it — Go after it still adds the lead and the deal and says *"The Estimator is turned off on this AI-Prowler"*, and Start an estimate says so instead of opening a blank page.

### Turning it on — or off

Home tab → **🧭 Set up AI-Prowler → Change my choices** → tick **🤝 Keep in touch with customers and find new work (CRM)** → Save, then restart AI-Prowler. The Setup panel then has a **CRM (customers, sales, marketing)** step with the CRM app's QR code, **📋 Copy link**, **📧 Email it to me**, and your Request-a-bid page link. It's the same switch as **Settings → 🧩 MCP Tool Configuration → CRM (customers, sales, marketing)**, so either place works; unticking it asks first.

The CRM starts **off** on a new install and stays **on** where it already holds data. Personal and server mode each keep their own choice. While it's off:
- Claude, Muse and Grok are offered none of the `crm_` tools;
- the CRM app and the Request-a-bid page say the CRM is turned off;
- the Bid Scout and the license-research agents don't run;
- the Business tab's CRM section shows *(not enabled)*.

Nothing is deleted — tick it again and everything is as you left it.

### The CRM app

Open **https://your-tunnel-address/crm/** on your phone (through **Remote Access**) or on this PC, and add it to your home screen. The **🏢 Small Business** tab has it ready under **🤝 CRM — Mobile URL for Customers, Sales & Marketing**: Copy, Email or QR, plus **⚙ CRM settings** (business name, the sign-up page's words and pictures).

It is its **own app** (December 18, 2026 — it used to be a tab inside the Jobs app; the Jobs app no longer has a CRM tab). Sign in with the same details as the Jobs app — your Bearer Token on a personal install; your AI-Prowler name and token on a server — but the CRM keeps its own sign-in, so signing out of one app doesn't sign you out of the other. If you had the CRM tab open in the Jobs app before, open **/crm/** instead and add it to your home screen. The **🧙** button at the top explains how the CRM works, step by step — it opens only when you tap it.

Slow jobs — getting and reading a bid's documents, for example — run **in the background** on AI-Prowler. The app shows *⏳ … you can keep working*, and you (and, on a server, everyone else) can keep using the CRM, the Jobs app and the other apps while it works.

| Tab | What it's for |
|---|---|
| **Home** | Counts at a glance and what to do first. |
| **Today** | One list: follow-ups due, service requests waiting for an answer, customers waiting for a reply, group messages ready to send, marketing steps due, plans waiting for approval, new or changed public bids and bids due soon, and lead-source trials ending. The 🔔 counts the same list. |
| **Messages** | Conversations waiting for you, with **Reply** (a draft; **Send now** asks Yes first) and **No reply needed**. The unmatched inbox: texts and emails from numbers nobody knows — link them to a customer or ignore them. |
| **Calendar** | Jobs, follow-ups, requests, campaigns and plan steps; tap to open. |
| **Customers** | Search; health badge (Good / Watch / At risk, with the reason); **+ New customer** (it checks for look-alikes first — same phone, email, name or company — and offers *Open them* or *Add anyway*). A customer's page: profile, tags, extra contacts, the timeline (filter by Messages, Notes, Money, Requests), requests and follow-ups. |
| **Sales** | Leads (with their source and the reply timer) and deals on a pipeline: stage, value, next step, expected close, won or lost with a reason. |
| **Public bids** | Bids the Bid Scout found, the **Can we bid?** card, and the bid sites it searches. See *Public bids* below. |
| **Lead sources** | Where your leads come from, what each costs and how it's going, plus your Request-a-bid page. See *Lead sources* below. |
| **Marketing** | Lists, group messages (one personal draft per person; **Send N** then **Yes**, 25 at a time), review requests, referrals, seasonal reminders, marketing plans and results. |
| **Requests** | Service requests by priority, with response targets. |
| **Reports** | Requests, response times, satisfaction, customers, sales and where your jobs come from; CSV export. |
| **Settings** | Connections (texting, email, WhatsApp — **Connected**, **Half set up ›** or **Not set up**), response targets, follow-up rules, health limits, **Trades & services**. (Your licenses, insurance and bonds are entered in AI-Prowler on the PC — see *Licenses, insurance and bonds* below.) |

**Resolving a request** schedules a check-in 3 days later and a "How did we do? Reply 1 to 5" text; a 1 or 2 puts a call-back on Today. **Nothing is ever sent on its own** — every text and email needs a person's Send and Yes, and Do-not-contact and text/email opt-outs are checked when drafting and again just before sending.

### Who can do what

| | Personal install | Owner | Manager | Staff | Field crew |
|---|---|---|---|---|---|
| Use the CRM | Everything | Everything | Everything | Yes | No — *"The CRM is only available to owner, manager and staff accounts."* |
| Group sends, marketing plans, settings, lead-source trials and spend, sign-ins, Bid Scout settings, Go after a bid | Yes | Yes | Yes | No | — |

### Trades & services

**Settings → Trades & services** lists what your company does (pick from about 30 trades — window cleaning, pressure washing, roofing, HVAC, plumbing, electrical, painting, landscaping… — or type your own; up to 25). It's used by the Bid Scout to find bids that fit, by the Lead sources plan to suggest where to start, and by the Request-a-bid page for its list of services. It doesn't depend on the Jobs app's service types, so it works even if you don't use the Jobs app.

### Lead sources

The **Lead sources** tab has one card per place leads can come from, grouped as **Free**, **Pay per lead**, **Ads** and **Commercial**: Google Business Profile, your Request-a-bid page, your website, referrals, Nextdoor, Yelp, Facebook, Google Local Services Ads, Thumbtack, Angi, Bark, Porch, Networx, HomeGuide, Houzz, Home Depot Pro Referral, Google Ads, ServiceChannel, property managers and public bids. **+ Add a source that isn't listed** adds your own (a local Facebook group, a supplier's referral program).

At the top, **Your coverage plan** shows this month's leads, booked jobs and spend; what you're using and trying; the source with the best (and highest) cost per booked job; gaps (for example *"Your Google Business Profile isn't set up here yet"*, or two paid trials at once); and the next sources to try for your trades.

Tap a card to see:
- **What it is** and **who it suits**.
- **How it charges** — free, pay per lead, credits, subscription or ads — with typical prices. Prices are marked with the month they were checked; they change, so check the site.
- **How its leads reach the CRM**, with the setup steps and your own private address filled in, ready to copy:
  - **Thumbtack** and **Angi** send leads straight to AI-Prowler (a webhook).
  - **Bark, Yelp, Nextdoor, Facebook** and others go through **Zapier** to AI-Prowler's Zapier address.
  - Many also email you each new lead — AI-Prowler reads the lead emails from Thumbtack, Angi, Bark, Porch, Networx, HomeGuide, Houzz and ServiceChannel.
  - Or type one in with **+ Add a lead from here**.
- **Your numbers** for the last 90 days — leads, answered in time, booked jobs, sales, spend and cost per booked job — and its leads, each with **Start an estimate** (opens the Estimator in a new tab with the customer filled in; if the Estimator is switched off it says so instead).
- **🧪 Try it** — a trial on purpose: how many days, a budget and a goal. **Today** reminds you when it's ending, with the leads, spend and booked jobs so far: **Keep it**, **2 more weeks** or **Stop**.
- **$ Add spend** (a subscription, ad spend or credits bought), **✏️ Status & notes**, and **🔑 Sign-in** — the user name, password and API key are kept **encrypted** on your AI-Prowler and never shown in lists; **👁 Show** reveals them to an owner or manager.

AI-Prowler never signs up, buys leads or signs in to a site for you.

### Your Request-a-bid page

Your own public page at **https://your-tunnel-address/crm/request** where homeowners and businesses ask you for a bid — no app or sign-in for them, and nothing to pay per lead. Turn it on and set its title, words, services, reply promise ("we'll get back to you within one business day") and an optional thank-you on the **Lead sources** tab's **Your Request-a-bid page** card. The card also has **📋 Copy the link** and **</> Button for your website**.

Each request becomes a lead with the reply timer running and shows on Today:
- It's counted for the source the customer picked under "How did you hear about us?". Add `?from=google_ads` (or `nextdoor`, `facebook`…) to the link you use in an ad, and its requests count for that source.
- A job outside your work area is still accepted, but marked **OUTSIDE YOUR WORK AREA**.
- The thank-you goes by text only if the customer ticked "It's OK to text me", otherwise by email.
- The card shows visits, requests and how many became customers.
- It's protected against robots and floods (a hidden spam field, a time check and limits per visitor).

### Public bids (Bid Scout)

The **Bid Scout** is an agent that searches public and private bid sites for work that fits your trades and area — cities, counties, school districts, state and federal buyers (SAM.gov), utilities, companies' supplier portals and general contractors' bid boards.

1. **Search area** — on the Public bids tab: your ZIP code and how many miles around it, and your trades. Change them any time.
2. **Bid sites** — the **Bid sites** part of the tab lists where it searches: To approve, Being searched, Paused and Retired. **🔎 Find more sites** asks the agent to look for more (15 to 30 at a time); **+ Add a site** adds one you know. **🔑 Account & key** keeps which account you use on a site and its API key (encrypted) — for **SAM.gov**, paste your free Public API Key there; that key is how federal bids are searched. The agent never registers or signs in, so AI-Prowler doesn't keep site passwords — keep them in your password manager. Sites that need a sign-in are marked for you to check by hand (Today reminds you) or send their bids to your bid email.
3. **Your bid email** — many sites (OpenGov, VendorLink, MyFloridaMarketPlace, BidNet, county vendor lists) only send bids by email. Use an address just for bid alerts. **You set it up in AI-Prowler on the PC: 🏢 Small Business tab → CRM → ⚙ Show CRM settings → 🔎 Scout bid email setup** (Outlook and passwords live on that PC; the CRM app shows the bid email and has a 🔌 Test button). **Two ways to read it** (**Read it with**): **Outlook on this PC** — **only the original (classic) Outlook** that came with Office (File / Home / Send / Receive tabs) can do this; the **new Outlook** app (or classic Outlook with the "New Outlook" switch on) can't be read without a password, so with it use an app password or turn the "New Outlook" switch off. If classic Outlook on this PC already has the address, no password is needed (Outlook signs in itself, the same way AI-Prowler's Outlook email setting sends); the setup looks for it when it opens, picks it for you, and **🔍 Find it in Outlook** looks again (starting Outlook if needed). **Sub-folder for bid alerts (recommended):** keep the alerts in their own folder — a Gmail label, or an Outlook folder such as Inbox › Bids that a rule fills — and type its name (**Use "Bids"** fills it in); blank reads the whole inbox. **Move bid alerts into this sub-folder** (tick it under the sub-folder): each search first moves the Inbox messages of the last 2 weeks that come from your email bid sites (their sender addresses) or were sent to your +bids address into the sub-folder, then reads them — so you don't need a filter or rule, and sites that won't accept a "+" address (VendorLink does this) work too: sign up there with your plain address (e.g. *aiprowlerllc@gmail.com*). Only those messages are moved; nothing else in the Inbox is touched and nothing is ever deleted. Each email site on **Bid sites** also says what to do if the site won't take the + address. **❓ How to make one** opens step-by-step instructions for Gmail (the +bids address and a filter with the label Bids), classic Outlook (New Folder under the Inbox, then Home → Rules → Manage Rules & Alerts to move mail sent to +bids or from your bid sites into it), the new Outlook / Outlook.com, Yahoo, iCloud and any other email (with the usual bid-site senders to filter on). Hover over any button for what it does. **❓ What's an app password?** (next to App password) explains that an app password is **not your normal email password** — it's a separate password your provider makes for one program, required once 2-Step Verification is on — and how to get one for Gmail, Outlook.com, Yahoo, iCloud and AOL (work Microsoft 365 accounts often block them: use Outlook on this PC). **Remove** only clears the saved bid email setup here (it asks first) — your mailbox, its folders and Outlook are not touched — and the email bid sites wait until you set one up again. Or **an app password** — for Gmail that's the 16-letter app password from *myaccount.google.com/apppasswords* (needs 2-Step Verification), not your Google password; the app refuses anything else, because Gmail does. **🔌 Test the bid email** opens it either way and says how many messages arrived in the last 2 weeks and how many are from your bid sites — it doesn't open or change any of them. (The new Outlook app can't be read this way; use classic Outlook or an app password.) The easy way with Gmail: sign up on bid sites with your Gmail address plus **+bids** — *yourname+bids@gmail.com* arrives in *yourname@gmail.com* — and in Gmail add a filter (search options → To: *yourname+bids@gmail.com* → Create filter → **Skip the Inbox**, **Apply the label** *Bids*, **Never send it to Spam**). Then in **🔎 Scout bid email setup** enter your Gmail address, how to read it (Outlook on this PC, or its app password) and the sub-folder **Bids**, and press **💾 Save bid email**; it fills in **Sign up on bid sites with** *yourname+bids@gmail.com*. A separate free mailbox works too. Then sign up for each site's bid alerts **with that sign-up address** (each email site on **Bid sites** shows "sign up with …"). The Bid Scout reads **only** that inbox, never your business email (it won't accept AI-Prowler's own address). It only opens mail from your bid sites, skips the AI for alerts that mention none of your trades, and when it's done with an alert it **marks it read** — or, if you pick it, **flags the ones with a bid for you** and marks the rest read — so you never have to manage that inbox. Nothing is moved or deleted. Until you add a bid email, those sites wait and Today says **Set up your bid email**. **Keeping your sign-ups current:** after you sign up on a site, tap **✔ I signed up** on it in **Bid sites** and pick how long the sign-up lasts (doesn't expire, 90 days, 6 months, 1 year). Each email site then shows *Signed up … · renew by …* and when its last alert came; Today reminds you 2 weeks before a sign-up ends (**↻ Renewed** after you sign up again), lists the email sites you haven't signed up for yet, and warns when a signed-up site has sent nothing for 45 days.
4. **Schedule** — daily, weekdays, weekly or monthly; **▶ Run now** searches straight away. A busy bar shows which site it's on.
5. **Bids** — each with its scope, area, due date, how well it fits, its **bid number**, and which requirements you meet (✅ met, ❌ not met, ❔ check). **🎯 Go after it…** adds a lead and a deal and starts the Estimator's **bid package** (see **Section 29 → Public bid packages**) — if the Estimator is switched off, the lead and the deal are still added and it says so; **Not for us…** asks why; **Remind me in 3 days**.
   - **The bid number** — many bid sites (VendorLink, BidNet, OpenGov…) open on their search page, not on the bid. The bid card shows **Bid number** with **📋 Copy**; paste it into the site's search. **🔗 The bid page** copies the number for you before it opens the site. When the alert had no number, the card says so and offers **📋 Copy the name** to search by the bid's name. Some sites (VendorLink, for one) only show a bid after you sign in, and then land on their search page — sign in, then search by the number or by the agency and title.
   - **Can we bid?** — a card at the top of the bids list, counting your open bids: **✅ Ready** (you have everything they ask for on file), **❌ Missing something**, **❔ To check** (a requirement the Bid Scout couldn't compare — read it yourself) and **– Not read yet**. Tap a count to show only those bids; tap it again to show all. Under it, **What bids ask for that you don't have on file** — for example *"Insurance - 2 bids need more than you have on file: up to $2,000,000; you have $1,000,000"*. If you have it, add it in AI-Prowler on the PC (see *Licenses, insurance and bonds* below) and the bids are re-checked and re-ranked at once; if you don't, decide whether it's worth getting (a bigger policy, a bond) or pass on the bid.
6. **Bid documents** — an alert or a listing only gives a title and a line or two; the solicitation says whether the work really fits. For a **strong match** (fit 75 and up — change it on **Bid Scout → Change → Read the documents of strong matches**, or turn it off) the Bid Scout gets the bid's documents from its public page and the AI reads them: what the buyer wants, the work items, whether it's really your work, the official due date and pre-bid meeting, the insurance / bond / license requirements (checked against yours), ⚠️ red flags and ❓ questions to ask the buyer. The fit score is updated and says *documents read*. It never signs in, registers or gets past a "verify you are human" page, and never downloads from SAM.gov — when a site needs you, the bid says **📎 add the documents**: download them on the bid site yourself, open the bid and tap **📎 Add the documents** (PDF, Word or text, several at once). **🔎 Get the documents from the bid page** tries any bid on demand, and **🔄 Read them again** after you add an addendum. Reading a bid's documents costs a few cents of the AI budget.
   - **It runs in the background.** Getting and reading documents can take a few minutes. The bid shows *⏳ Getting the documents from the bid page and reading them - you can keep working* (or *⏳ The AI is reading the documents*), the app checks again every few seconds and shows the result when it's done. Meanwhile the CRM — and on a server every other user and app — keeps working. If AI-Prowler was restarted while it was reading, the bid says *The last reading stopped before it finished* — tap it again.

The Bid Scout uses the AI agents' key and budget (🏢 Small Business tab → 🔑 Agent API Key).

### Licenses, insurance and bonds

What your business holds is a **CRM setting**, so it's entered in **AI-Prowler on the PC**: **🏢 Small Business tab → 🤝 CRM — Licenses, insurance & bonds (for the Bid Scout's bid matching)**. (The CRM app is where you *use* it — the **Can we bid?** card on Public bids.)

**Why it matters:** the Bid Scout reads what each public bid requires — licenses, insurance amounts, bonds — and compares it with this list: ✅ met, ❌ not met, ❔ check. That comparison is **20 of a bid's 100 fit points**, and anything missing takes **10 more off**, so it decides how bids rank in the CRM app (each bid's fit reason says *requirements 3/4 met*). The Estimator prints the ones marked **Print on bids** in your bid packages.

- **The list** shows each one with its number, limits and expiry date — **red** once it has expired (it no longer counts for any bid), **orange** when it expires within 30 days. Expiry reminders also show on the CRM app's Today.
- **➕ Add** / **✏ Edit** open a form:
  - **What it is** — License, Insurance, Bond, Registration, Certification or Other;
  - **Name** (e.g. *General liability*, *Performance bond capacity*, *Certified roofing contractor*), **Number**, **Issued by** (state board, insurer, surety);
  - **Limit (each)** — insurance: per occurrence; bond: the most one bond can be. A bid asking more is ❌. **Limit (total)** — insurance: aggregate; bond: total bonding capacity. Type **1M** or **1,000,000** — both work;
  - for a license: **Holder**, **Holder's role** (a license counts for bids only when its holder qualifies the company — owner, primary or secondary qualifier, financially responsible officer, or the company itself), **License level** (state certified, state registered, local, business tax receipt) and **Trade / category** (matched to the bid's words);
  - **Where it counts** — FIPS codes, a ZIP code or an address, comma separated (e.g. *12* for all of Florida, *12127* for Volusia County); blank for insurance and bonds;
  - **Starts** and **Expires** (YYYY-MM-DD), and **Print on bids**.
- **Retire** takes one off the list (it asks first; it stops counting for bids). **🔄 Re-check bids** checks every open bid again.

**Saving, editing or retiring re-checks your bids at once**, so the CRM app's ✅ / ❌ and the bid ranking use what's on file straight away. You can also ask Claude, Muse or Grok (*"Add our general liability: $1M each, $2M total, expires 2027-06-30"* — tool `crm_credentials`).

### License and permit rules

The license and permit rules — what each state, county and city needs for a kind of work — are shared with the Estimator, and research agents keep them up to date. Ask *"Can we do electrical work in DeLand?"*; a public bid's license requirements are checked against these rules and your licenses above.

### The CRM agent (🤖 Agent tab)

The same AI assistant as the Service Desk and Jobs agents can work your CRM for you. It has the same controls: each step is **Off**, **Suggest** (it drafts, you approve) or **Auto**, with its own **Practice mode** (it only shows what it would do — turn it off when you trust it), and the same diagram colours.

| Step | What it does |
| --- | --- |
| **Speed to lead** | A new lead with no reply yet: a short, friendly first reply in your name (no prices, no links); sending it stops the reply timer |
| **Qualify** | Rates each new lead **Hot**, **Maybe** or **Not for us**, with the reason, as a note on the lead (nothing is sent) |
| **Follow up** | A lead you answered who went quiet, or a deal with no activity: a short check-in, or a call-back task for you |
| **Reviews** | A happy customer from a recent job: your saved review-request message with your review link (needs the link saved in Marketing) |
| **Lead sources** | Once a week, which sources bring booked jobs and at what cost; when a source's trial ends, it suggests keep, 2 more weeks or stop |

**Where:** the CRM app's **🤖 Agent** tab (owners and managers) — what's waiting for your OK (✅ Approve / ✏️ Edit / ✖ Reject), practice results to rate 👍 / 👎, and **⚙️ CRM agent settings and diagram**. The same settings are on the PC under **🏢 Small Business → 🤝 CRM Agent & settings** (on a server, settings are changed there). You can also ask Claude, Muse or Grok — the tool is `crm_agent` (*"What is the CRM agent waiting on?"*).

**Always, whatever the settings:** email first; a text only to someone who said texts are OK (the Request-a-bid page's tick box, or a customer with texts on); nobody marked **Do not contact** or who texted STOP; leads from **Thumbtack, Angi, Yelp** and other marketplaces are drafted for you to send on that site; a lead-source trial decision always waits for you. It never buys leads, signs up or signs in anywhere, sends group messages, or changes prices or deals. It uses the agents' shared key and monthly budget (🏢 Small Business → 🔑 Agent API Key) and stops when the CRM is switched off.

### The sign-up page

The **🏢 Small Business** tab's CRM section also sets up a public sign-up page at **https://your-tunnel-address/crm/signup** (Copy / Email / QR / website code) — people leave their details and become leads. (AI-Prowler's own software trials use it in *trial* mode.)

### Tools

All 56 `crm_` tools are listed in **Section 6 → CRM tools**.

### When something isn't right

- **The CRM app says the CRM is turned off** — tick **CRM (customers, sales, marketing)** in Settings → MCP Tool Configuration (or pick it in Set up AI-Prowler) and restart.
- **The CRM tab is gone from the Jobs app** — the CRM is its own app now: open **https://your-tunnel-address/crm/** (Small Business tab → 🤝 CRM → Copy / Email / QR) and sign in there.
- **A bid says ❌ but you have it** — add it (or fix its limit, expiry or holder's role) in **🏢 Small Business → 🤝 CRM — Licenses, insurance & bonds**; the bids are re-checked when you save. An expired one never counts.
- **"The Estimator is turned off on this AI-Prowler"** — Go after it added the lead and deal but no estimate; turn the Estimator on in **🧭 Set up AI-Prowler → Change my choices**, then tap **🏛 Start bid package** on the bid.
- **A bid's documents say "The last reading stopped before it finished"** — AI-Prowler was restarted while it was reading; tap **🔄 Read them again** (or **🔎 Get the documents from the bid page**).
- **"The CRM is only available to owner, manager and staff accounts"** — field crew accounts have no CRM.
- **A Send button is missing** — group sends, settings and approvals are for owners and managers.
- **The Bid Scout found almost nothing** — check the search area (ZIP and miles) and that at least one trade is picked; approve the sites waiting in **Bid sites**; add your SAM.gov API key.
- **Email bid sites say "Waiting for your bid email"** — add your bid email (Bid Scout → Change). If it says the sign-in was refused, check the app password (Gmail: Google account → Security → App passwords) and that IMAP is on in Gmail's settings. A bid you know about wasn't found? Check you signed up on that site with the bid email, and add a keyword if the bid uses unusual wording for your trade.
- **Connections show "Half set up"** — tap it to see what's missing (for example email sending set up but not reading, or texting with no number).
- **Request-a-bid page says it isn't taking requests** — turn it on in **Lead sources → Your Request-a-bid page** (and check the CRM is on).

---

## Appendix A — MCP Protocol Version Notes

AI-Prowler uses Streamable HTTP transport for Claude.ai and stdio transport for Claude Desktop.

| Feature | Requires |
|---|---|
| Basic tool calls | mcp >= 1.0 |
| `stateless_http` in FastMCP constructor | mcp >= 1.2.0 |
| Streamable HTTP transport | mcp >= 1.1.0 |

To upgrade: `pip install --upgrade mcp`

---

## Appendix B — Privacy Details

**What stays on your machine:**
- All document content
- The ChromaDB vector database
- All embeddings
- Bearer tokens and credentials
- The AI-Prowler configuration
- Self-learning knowledge base
- SMS inbox and thread logs

**What leaves your machine:**
- Text of retrieved document chunks (when Claude, Muse, or Grok processes them)
- Anonymous daily heartbeat (install_id, version, edition, mode, OS, chunk count, tool call count)
- Subscription check (reads public registry from GitHub — no data sent)
- Update check (read-only version check)
- Outbound SMS/email content (sent via your configured provider: Twilio, SendGrid, SMTP, etc.)
- Addresses you look up on a map, for a route or for the weather (OpenStreetMap, the US Census), and the area shown on the Estimator's satellite map (Microsoft's Planetary Computer, USGS). What you highlight, and the pictures you keep, stay with you unless you press **✨ Run AI design**, which sends up to 3 of them to the AI you chose

**What is never sent:**
- Original document files
- Full document content
- Bearer tokens or credentials
- Self-learning data
- SMS message content to AI-Prowler servers (messages go provider → recipient directly)

---

## Appendix C — Python Dependencies

| Package | Version | Purpose |
|---|---|---|
| chromadb | 1.0.12 | Vector database for document chunks |
| sentence-transformers | 3.3.1 | Embedding model (all-MiniLM-L6-v2) |
| huggingface-hub | 0.26.5 | Model downloads — pinned to avoid Errno 22 bug |
| transformers | 4.44.2 | Tokenizers — pinned for deterministic installs |
| pdfplumber | >=0.10.3 | PDF text extraction |
| python-docx | >=1.1.0 | Word .docx extraction |
| openpyxl | >=3.1.0 | Modern .xlsx Excel extraction |
| xlrd | >=2.0.1 | Legacy .xls Excel extraction |
| python-pptx | >=0.6.21 | PowerPoint .pptx extraction |
| beautifulsoup4 | >=4.12.0 | HTML tag stripping |
| striprtf | >=0.0.26 | RTF control code removal |
| odfpy | >=1.4.1 | OpenDocument .odt extraction |
| pytesseract | >=0.3.10 | OCR wrapper for Tesseract |
| pypdfium2 | >=4.0.0 | PDF page rendering for OCR |
| pillow | >=10.0.0 | Image I/O for OCR |
| extract-msg | >=0.45.0 | Outlook .msg email parsing |
| requests | >=2.31.0 | HTTP requests (subscription checks) |
| uvicorn | >=0.29.0 | ASGI server for HTTP MCP transport |
| twilio | >=8.0.0 | SMS and WhatsApp (Twilio provider) |
| mcp | latest | MCP SDK (FastMCP) for tool server |

> **Note:** `torch` (PyTorch) is intentionally not listed in `requirements.txt`. The installer detects GPU presence and installs the correct build automatically.

## Lexi — your AI-Prowler assistant

Lexi is AI-Prowler's assistant and dispatcher. She is an additional way to use
AI-Prowler — direct use of the apps and asking Claude, Grok, or Muse through
AI-Prowler still work exactly as before.

- **Desktop:** the **Lexi card** on the Home tab (on a server, the Server tab) lets you turn Lexi on or off,
  choose **Printed text**, **Voice dialog**, or **Text + Voice**, see setup
  status, and open Lexi (**Open Lexi** / **Help me set up**).
- **Phone:** next to **Open Lexi** on the Home tab's Lexi card, **📋 Copy**,
  **📧 Email** (the link with sign-in and install steps, never your token) and
  **📱 QR** (scan it from your screen) give you Lexi's phone link
  (`https://<your AI-Prowler link>/lexi/`; set up Remote Access first). Open it on
  the phone and **Add to Home Screen** to install Lexi as an app. Sign in with the same AI-Prowler sign-in as the
  other apps (personal token, or your name and password on a server).
- **Updates:** when AI-Prowler gets a newer Lexi, the Lexi app on your phone or
  desktop shows **🔄 A new version of Lexi is available** — tap **Refresh Now**
  (or **Later**). No need to remove and re-add the app. It checks when you open
  Lexi, when you come back to it, and every 5 minutes.
- **Speech speed:** in Lexi's Settings, tap **−** / **+** (10% a tap, 50%–200%)
  or drag the slider. It changes her own voice and the device voice; her
  recorded clips (greeting, briefing…) always play at normal speed. **Voice
  pitch** raises or lowers her voice the same way (on her own voice up to about
  half an octave either way; each pitch is made once on your PC, then reused).
  Tap **▶ Test voice** to hear her greeting words with your current speed and pitch.
    Picking a different device voice plays a sample of it right away.
  - **Opening apps:** "open Jobs" opens the app only in the window where you asked: on the PC
    if you asked on the PC, on the phone if you asked on the phone. Asked through Siri, Lexi
    tells you she can't open an app from there. On a phone, **Open full Lexi** opens in the same window, not in a new one
    each time. In Lexi beside the AI-Prowler window (since 2026-12-26), an app opens in your browser at the address shown on the
    🏢 Small Business tab (`https://…/desk/`), the one you copy and share, so it uses the sign-in you already have there. With no
    Remote Access set up, or no internet, it opens at this PC's own address (`http://127.0.0.1:8000/desk/`). An Estimator sign-in screen left open goes away by itself once you have signed in to Lexi, Jobs or the CRM
    in the same browser or home-screen app.
  - **iPhone play button:** while Lexi talks, the iPhone shows a play card named **Lexi**; it goes
    away when she finishes. If tapping it ever opens the Estimator instead, remove the Estimator
    icon from the Home Screen, open the Estimator in Safari and add it again.
- **Lexi's screen (2026-12-25)** works like Claude chat, so you can go back and forth between the two. It is the same on
  a phone, on a computer and, smaller, in the floating Lexi:
  - The **conversation** fills the screen. A long answer starts at its first words and moves down at the speed Lexi talks,
    so you can read along without scrolling; with **Printed text** it moves at about the same speed. Cards follow the same
    way. Your own words show at once. Scroll down to read ahead, or scroll up to read back; it stays there until the next
    message. **Stop** stops the moving too.
  - The **bar at the bottom** has everything to ask with: type and tap **Send**, **+** for a photo or a file, the
    **camera** (phones and tablets), and **🎤 Talk**. **Stop** shows there while she speaks.
  - **Cards to approve** are in the conversation, right where she asked. Once you tap **Approve** or **Hold**, the card
    becomes one line saying what you chose. Each button only works for its own card.
  - **Talk** makes her large and she listens at once. Tap **Done** when you have finished speaking, **Talk** to go on, and
    **End** to go back to the conversation; End while she is listening throws away what you just said. The arrow at the
    top goes back too, and lets her finish her answer. A card to approve shows under her while you talk.
  - The **menu** (☰, top left) has **New conversation**, **Printed text / Voice dialog / Text + Voice**, and **Lexi
    settings**. In the floating Lexi it also has **My size** and **Open full Lexi**.
  - **New conversation** (also the pencil at the top right) empties the conversation: tap it, then tap **Tap again to
    clear**. It clears on every open Lexi window and Lexi starts fresh, without the earlier questions. A card waiting for
    your approval and her activity log are kept.
  - Her **activity log** ("Lexi, what did you do today?") keeps **7 days**; older days are deleted by themselves. It has one
    short line per answer or action, and a size limit, so it never grows without end.
- **Reduced motion** (Lexi's Settings) keeps her picture still. Switching it on or off works
  right away, in every open Lexi window; no need to reopen Lexi. If she is playing a
  recorded clip, the change shows when it ends. Live Lexi, if installed, needs up to about
  a minute to load again after you switch it off.
- **Lexi's own voice (recommended, since 2026-12-30):** the voice of her greeting, for all her answers. On the **Home** tab, in the
  Lexi card, click **⬇ Download Lexi's voice**. It asks once before it starts. You can
  keep working, and a stopped download continues where it left off. **Remove** deletes it.
  - With an NVIDIA graphics card of 6 GB or more: about 7 GB to download, 9 GB of disk space (15 GB free while it installs).
    While Lexi is open it uses about 4 GB of graphics memory and 5 GB of memory (RAM).
  - Without one: about 4 GB to download and 6 GB of disk space (10 GB free while it installs). It works, but slowly: until a new
    sentence is ready you hear your device's voice. Sentences she has said before play in her own.
  - It isn't part of AI-Prowler's installer. It runs only on your PC: no AI credits, nothing is sent out. On a company server, install
    it on the server PC; everyone hears it.
  - **When memory runs short:** if the graphics card or this PC's memory stays nearly full while Lexi is open, or her voice can't keep up, she
    closes her own voice (about 4 GB of graphics memory) and speaks with your device's voice. She tells you why, once, in the chat. When there
    has been room for about 3 minutes, her own voice comes back by itself and she tells you that too. If memory runs short again soon after, she
    waits longer the next time, up to 30 minutes. To get room sooner, close other programs that use the graphics card, such as games.
  - Lexi isn't a real person: her picture, her clips and her voice are made with AI.
- **Live Lexi (optional):** makes Lexi's face move while she talks, instead of her still
  photo. On the **Home** tab, in the Lexi card, click **⬇ Download Live Lexi** (about 6 GB
  to download, 8 GB of disk space, 15 GB free while it installs; AI-Prowler stays usable and a stopped download
  continues where it left off). It isn't part of AI-Prowler's installer. When it is done,
  the **Live Lexi** box switches it on or off, and **Remove** deletes the download.
  - **Is my PC good enough?** the last lines of the Lexi card show what your PC has and a mark for her voice and for Live Lexi: ✅ recommended,
    🟡 works but could be better, ⚠️ not recommended, or ⛔ can't run, with the reason. AI-Prowler checks each time it starts. While Lexi is
    open, Live Lexi and her voice together use about 8 GB of graphics memory and up to 8 GB of memory (RAM).
  - It needs an NVIDIA graphics card with **12 GB** of memory, at least 16 GB of RAM (32 GB is better) and Lexi's own voice on
    this PC; without it, **Download Live Lexi** sends you to **Download Lexi's voice** first. It runs only on your PC: no AI credits, nothing is sent out.
  - It loads after her voice, usually within a minute of opening Lexi.
  - **Need the memory for another program? Just close Lexi's pop-up** (tap her picture, or the line at its top right). About half a
    minute later her voice and Live Lexi are out of memory; that frees about 8 GB of graphics memory. If you leave her open
    behind another window, it happens after 5 minutes. With only her small picture showing, nothing is loaded. When you open her
    again it loads again: her own voice takes about 20 seconds, Live Lexi up to a minute, and until then she uses your device's voice for new
    sentences and her still photo. On a shared server it's freed when nobody has her open.
  - She may wait up to about 4 seconds before her first sentence so her face can keep up.
    When the card falls behind her voice, she is drawn with fewer pictures a second, and if that isn't enough, her
    face moves for the part of the sentence that is ready and is her still photo for the rest. Her voice and the
    answer are never affected.
  - Phones always use the still photo, to save mobile data. Her greeting, briefing and
    other recorded clips play everywhere, with or without Live Lexi.
- **Many people on one server:** Lexi's voice is loaded **once** and shared by everyone
    (about 4 GB of graphics memory in total, not per person). Each person has their own
    conversation, which takes well under 1 MB. Questions are answered side by side, so
    one person's long question doesn't hold up anyone else.
    - Her voice makes one new sentence at a time and people take turns. On a laptop
      RTX 5070 Ti that is enough for about two people listening all the time. When more
      people want new sentences at the same moment, the extra ones hear their own
      device's voice for about 20 seconds, then Lexi's page tries her voice again. Sentences she
      has said before, and her greeting, are played from a saved copy.
    - Live Lexi draws one person's face at a time; the others see her still photo.
  - **Hey Siri, Ask Lexi (iPhone):** in the Lexi app on your iPhone, open Settings >
  **Ask Lexi** and tap **Add "Ask Lexi" to Siri**. Lexi copies a setup code for
  this phone; tap **Open Shortcuts**, paste the code when asked, and tap
  **Add Shortcut**. Then say "Hey Siri, Ask Lexi" and ask your question; Siri's
  voice reads her answer. Each phone's key can be revoked in the same place.
  - **In the car (CarPlay):** nothing more to install. With the iPhone connected to CarPlay, say "Hey Siri, Ask
    Lexi", or hold the voice button on the steering wheel and say "Ask Lexi". Siri reads the answer; there is no
    picture of Lexi on the car's screen. In the iPhone's Settings, under Siri, switch on **Allow Siri When Locked**,
    and try it once before you drive. The phone needs Remote Access to reach your AI-Prowler. Or ask Lexi:
    *How do I use Lexi in CarPlay?*
  - **Android:** "Hey Google" and Android Auto can't ask Lexi; Google allows that only for apps from its store.
    Instead, make a one-tap button: in Lexi's Settings press **Create a key for a phone** and **Copy script**, and
    paste it into a new Scripting shortcut in the free app HTTP Shortcuts. Not for use while driving.
- **On an AI-Prowler Server (2026-12-23)** Lexi goes by your sign-in and role:
  - **Setup** is for the owner. "Help me set up" walks the owner through the server's own steps, and she
    offers it by herself only in the AI-Prowler window on the server PC, never in an app;
    everyone else is told to ask the owner and gets no setup reminders.
  - **Field crew** can ask about and work on what is theirs: their jobs (status, notes, pause, clock in and out),
    their route, their trips and vehicle, tickets assigned to or filed by them, texts and emails they send, and the
    documents and learnings their sign-in may search. They can also **look at estimates and plans** ("What's the total
    on the Miller roof?", "Open the estimator"), without costs or margins and without changing anything, and do
    **their own HR things**: days off left, asking for time off, hours, clocking in and out, HR tasks and papers, and a
    message to HR. Lexi shows HR answers on the screen and doesn't read them aloud, and anything that changes
    something shows a card to approve first. "Clock me in" can mean a job or the working day, so she asks when it
    isn't clear. No invoices, no CRM, no price list, nothing from other people's HR records, and not another person's
    jobs, route, trips or texts. Through Lexi they can't email the server's files.
  - **Crew without a Claude account:** with this, a crew member needs only their AI-Prowler name and token. Lexi runs on
    the server's Agent API Key, so set a monthly budget and a limit per person (**What Lexi costs, and limits for each
    person**). Owners, managers and staff can keep using Claude, Grok or Muse as well.
  - **Staff** see all jobs, customers, tickets and estimates and their own HR things, but nobody else's HR and not other
    people's private tickets.
  - **Managers** also get HR, backups, exports, the price book and the call log. **Only the owner** can have
    Lexi change AI keys and budgets, agent roles, Service Desk settings, or import data.
  - Lexi never offers personal-only features (the Remote app, coding and script tools), and says so when an app
    is switched off. When she searches documents she finds only what your own sign-in may see.
  - An approval is checked again when you tap it, so it won't run if your role changed meanwhile.
- **First time:** Lexi asks in printed text how you would like to work with
  her. Nothing is selected until you choose. Printed text never opens the
  microphone or speaks aloud.
- **Floating Lexi:** a small Lexi bubble floats over the Jobs, CRM, Service
  Desk, Estimator, HR Admin, HR Portal, and Remote apps. She starts at the upper
    right, on top of everything (also in full screen). Drag her anywhere
  inside the app window (she stays inside that window), tap to open her, and
  type or talk without leaving the app. It is the **same one Lexi** as the
  panel and your phone: the same conversation, mode, and pending confirmation
  follow you from app to app, she knows which app/screen you are in, and only
  the window you last used speaks aloud — she never talks from two windows at
  once. She uses each app's existing sign-in; if you are not signed in to an
  app, the bubble stays out of the way. The bubble always shows Lexi's
   picture with a status dot (green idle, teal speaking/listening, red
   needs you). Tap the big **–** button at the top of her conversation
   popup (or press Esc) to minimize her back to the bubble; tap the
   bubble to reopen the same conversation. She remembers minimized or
   open per app on this device.
  - **My size (2026-12-24):** in the floating Lexi's popup, open the menu (☰) and tap **1X**, **2X**, **3X** or **4X**
    to make her picture larger. Your choice is kept on this device, the same in every app.
    When a large Lexi leaves too little room, her popup opens beside her. In a small window
    she is only as large as fits, at most half its height.
- **Microphone status:** in Lexi settings (in the floating Lexi: the menu ☰) she shows whether she may use the microphone: 🟢 on, ⚪ not
  allowed yet, or 🔴 blocked, none found, or in use by another program. The button beside it asks again
  (**Allow microphone** / **Try again**) and the words under it say what to change. Once you have chosen
  *Block*, only you can undo it in the browser or phone settings; no web page can. On a server PC with no
  microphone, reached by remote desktop, it says **none found**: open Lexi on your own PC or phone instead.
- **Which voice answers:** when Lexi's own voice is installed, she uses it everywhere. When it isn't, each device
  uses one of its own voices, picked under **Voice for Lexi's answers on this device**. The list differs between
  devices because the voices belong to the browser or phone: Microsoft's natural voices (Michelle, Aria, Jenny) are
  only in Microsoft Edge on a computer, and an iPhone lists Apple's. Your choice is kept separately for computers
  and phones. Voices with *Online* in their name are made by Microsoft over the internet.
- **Voice** is push-to-talk: press **Talk**, speak, press again to stop. The
  microphone indicator is lit only while recording, and captions/transcript
  are always shown. Speech is transcribed on your own PC (faster-whisper). **Lexi supports English only for now**: she listens with an English transcription model, speaks with an English device voice, and always answers in English — if you ask in Spanish she replies in English asking you to ask in English.
  Known lines (greeting, morning briefing, onboarding, done, held, offline)
  play Lexi's real pre-rendered voice with lip-sync; other lines are spoken
  with a voice you can choose in Lexi settings (rate and pitch too) while
  Lexi's mouth follows the words, with captions. Her mouth, jaw, and
  cheeks move as one face (the animation warps her own home-pose
  picture rather than pasting a mouth patch over it), so there is no
  visible box or jump when she starts speaking. Lexi stays in one
  continuous animated view — she blinks and breathes while idle, shows
  listening/thinking expressions, and every scene change smoothly morphs
  through one standard home pose before branching to the next response,
  so transitions never flicker or jump (reduced-motion and avatar-off
  settings still win). Lexi's animation uses pre-rendered clips and
  **no AI credits**. Ask "where are you?" and she will name the app and
  screen she is in.
- **One line at a time:** when Lexi has several things to say at once
  (for example the greeting and then your morning or end-of-day
  briefing), she says them one after another in order — never two
  voices at once, and never from two windows at once. If your
  browser blocks her voice until you interact, everything she was
  going to say waits behind **Tap to hear Lexi** and plays in order
  after you tap. **Stop**, **Talk**, or sending a new message
  interrupts what she is saying and anything queued behind it.
- **Guided setup:** if setup is not finished, Lexi offers to help when you
  open her in the AI-Prowler window. In the apps (Jobs, CRM, Estimator and the others, and Lexi's own
  app) she never brings the setup up; there "What do I do next?" is always about the page you're on.
  Say or type **"help me set up"** (or "check my setup") and she
  walks you through what is left, one step at a time, in printed text, voice,
  or both — no AI key required and no AI credits used. Each step explains why
  it matters, where to go, and shows buttons: **Take me there** (on the
  desktop she selects the right tab, scrolls to the section, and highlights
  it; steps with an app screen link straight to it), **Done — check again**,
  **Skip for now**, **Back**, **Repeat**, and **Ask me later**. You can also
  just say "next", "skip", "back", "repeat", "done", "fix that", "take me
  there", or "stop". Lexi checks completion using the same detection as the
  Setup Center — she does not mark a step done just because you said so, and
  for steps she cannot detect she asks you to confirm what you see. Skipped
  steps stay visible as pending setup, your place is saved if you stop, and
  when setup is complete she stops offering (say "review setup" to walk
  through it again). **Never speak or type a password, token, or API key to
  Lexi** — enter secrets only in the real setting box in AI-Prowler; Lexi
  only checks whether one is present, and redacts anything secret-looking
  from the conversation. The Setup Center on the Home tab always has the
  same checklist if you prefer to do it yourself.
- **Pending-work summaries:** ask Lexi **"what's pending"**, **"what
  needs me"**, **"morning briefing"**, **"end of day"**, or for one app
  ("CRM summary", "unpaid invoices summary"). She reads counts and the
  top items from your local Jobs, CRM, Service Desk, Estimator, HR
  (manager/owner only), money, and setup data — read-only, no AI credits,
  nothing marked read, moved, or sent. Items are ranked (overdue first),
  the card shows the full list with when it was generated, and tapping
  **Open** on an item opens that app screen. If a source cannot be
  checked she says so instead of guessing. Field crew summaries omit
  money amounts and HR items. Morning/end-of-day summaries are
  **opt-in** in Lexi settings, with times and quiet hours you choose;
  each scheduled summary is delivered once, never repeated. The morning
  briefing starts with Lexi's pre-rendered briefing line, then the
  summary itself in printed text and/or voice with captions.
- **Smart Lexi tasks and answers:** give Lexi a multi-step goal such
  as **"get tomorrow ready"** or "check the weather, then create a job
  for Alvarez". She shows a visible plan, runs one step at a time, and
  pauses at every consequential gate with the exact confirmation card.
  Say **"pause task"**, **"resume task"**, **"cancel task"**, or
  **"task status"**; partial completion is reported step by step with
  links to records touched, and a per-task budget caps reasoning spend.
  Ask questions such as "what does the warranty say?" and Lexi cites
  the record or document she checked, or says plainly when she has no
  checked source. Say **"open job 42"**, **"open estimate 18"**, or
  **"open CRM"** and she opens that exact record highlighted where the
  app supports it, or the app screen with manual instructions where it
  does not. Suggestions inside a task never run without confirmation.
  - **Hear Lexi (no popup):** Lexi greets you once every time you freshly open her panel (new tab, reload, or reopening the floating bubble in an app), even though the conversation itself continues where it left off - the greeting line itself appears in the transcript only once, so reopening never spams it. Browsers block sound on a brand-new tab until you interact with that page, so if Lexi's greeting (or another spoken line) cannot play yet, she goes straight to the greeting - picture, caption and transcript visible immediately, state Idle instead of pretending to speak - with a small **Hear Lexi** button above the typing bar. There is no popup covering the page. Your first tap or click anywhere on the page (including her picture or the typing box), or a key press outside the typing box, plays the held line(s) once, in order; pressing **Hear Lexi** does the same. Typing a question does not trigger the greeting, and sending it (or pressing Talk/Stop) supersedes the held greeting so a stale greeting never plays over the answer. Press **Esc** to dismiss the held spoken line without playing it (Esc also closes her menu and settings, and minimizes the floating Lexi); the words stay in the transcript and captions either way. In the floating widget the same small button sits inside the widget panel, and only interacting with the widget itself starts her speaking - clicking elsewhere in the app does not. To let Lexi greet you without a tap in Microsoft Edge, open **Settings > Site permissions > Media autoplay** and set this site to **Allow** (also noted in Lexi's Settings) - Lexi cannot bypass your browser's autoplay policy. Opening Lexi from the Home tab does **not** count as interacting with the browser page: the desktop app opens a fresh browser tab for her, and that new tab may still require one tap before she can speak. The same browser rule applies to the installed Lexi PWA and to localhost - neither is exempt from autoplay blocking. With the animated Lexi off or reduced motion on, known lines are spoken with the device voice instead of the clip, never silently.
  - **Lexi browser test (for David / support):** `run_tests_lexi_e2e.bat` runs the Playwright Lexi browser suite headless against a throwaway sandbox (fake sign-in, temporary settings/data, no API keys or spend); `run_tests_lexi_e2e.bat --human` (or `run_tests.bat lexi-browser --human`) opens a visible, slowed-down browser so you can watch the greeting (no-popup blocked state, inline Hear Lexi button), CRM pending, widget and printed-mode cases like a person. `run_tests_lexi_e2e.bat --fidelity` runs the silent-open no-popup tests (`tests\lexi\browser\test_lexi_fidelity.py`) in real Edge with a persistent profile, service workers allowed, and no simulated autoplay seam; those tests skip honestly (never pass) when the automation browser grants user activation / allows autoplay, so a manual fresh-Edge open is the real proof of the blocked path. Logs go to `test_logs\lexi_e2e_*.log`; failure screenshots/traces go to `tests\lexi\browser\artifacts\`.
- **Settings** (in the Lexi panel): mode, animated Lexi on or off, captions,
  reduced motion, dynamic-line voice/rate/pitch, summary opt-in with
  morning/end-of-day times and quiet hours, and transcript history
  (off by default). Mode follows the one Lexi everywhere;
  voice, captions, and widget position are per device.
- **Operate AI-Prowler through Lexi:** ask Lexi to look something up,
  create, schedule, send, or charge (for example "create a job for
  Alvarez tomorrow" or "what is the weather?"). She uses your Agent
  API Key (Claude/Grok/Muse, Small Business tab) and only the tools
  allowed for your role; read-only lookups run right away, and anything
  consequential first shows an **exact confirmation card** - recipient,
  amount, date, and record - that you approve by tapping **Approve**
  (or an action phrase like "send it" where allowed). A bare "yes"
  never sends, charges, or deletes; deletes and charges over your tap
  threshold always need a tap. **Hold** means nothing happens. Say
  **"undo"** within a minute where an inverse exists, **"fix that"**
  to reopen the last action, or **"what did you do today"** for her
  audit summary. Every action is audit-logged with secrets redacted.
  Work on a drawing opens the app screen instead.
  Without an Agent API Key, setup help and summaries still work and
  Lexi says so plainly.
- **Turning Lexi off (rollback):** use the **Use Lexi** switch on the
  Home tab card or in Lexi settings. When Lexi is switched off, the
  floating bubble hides, and message, setup, summary, action, task,
  approval, and voice-transcription requests are refused — nothing can
  be sent, charged, or deleted through Lexi while she is off. Direct
  use of every app, the Setup Center, and asking Claude, Grok, or Muse
  through AI-Prowler keep working exactly as before. Turn her back on
  from the same switch; your mode and settings are remembered.
- **📎 Attach a photo or a file (2026-12-25):** tap **+** under the typing box, in Lexi's app or the floating
  Lexi, on a phone or a computer, and ask about it: "what is this part?", "what does this letter want from me?",
  "add up the hours in this sheet". On a phone or tablet the camera button beside it opens the camera; on a computer you
  can paste a picture into the typing box. Sent without a question, she tells you what it is.
  - **Save it to a job or a folder:** say "save this to the Alvarez job", "save it to this job" (the job you have open in
    the Jobs app) or "put it in my Kitchen folder". She shows a card with exactly where it goes; nothing is saved until you
    approve. On a job it goes where the Jobs app's **Photos** go: Documents\\AI-Prowler\\JobPhotos\\(job number) on the
    AI-Prowler computer. A folder must be one AI-Prowler may write to; ask for a new one and she makes it there. On a
    server everyone saves to their own folder, and field crew only to their own jobs. A file that is there is never
    replaced. Large phone photos are saved at 2600 dots on the long side.
  - **Kinds:** photos (JPG, PNG, HEIC, WebP), PDF, Word (.docx), Excel (.xlsx), CSV and text files. Up to 25 MB each
    and 5 at a time. Of a scanned PDF without any text she sees the first 4 pages. For a plan set, use the Estimator.
  - **Where it goes:** the file stays in the memory of your own AI-Prowler, in your own conversation. It is not
    saved or indexed unless you ask her to save it, and nobody else on the server sees it. It is gone when you tap **✕**, clear the
    conversation, after two hours without use, or when AI-Prowler restarts. What she reads of it goes to the AI company
    of your Agent API Key; a photo is made smaller first and loses its hidden place and camera details.
  - **Cost:** it needs an Agent API Key. A photo or a long file makes a question cost more than a plain one, and it is
    read again with each question while it stays attached. Tap **✕** when you are done with it.
  - What a file says is only something to read; Lexi doesn't follow instructions written in it.
- **The same by voice as by typing (2026-12-25):** talking, Lexi can use every tool she can use when you type. Before a
  change asked for by voice she shows the card to approve. HR records, call transcripts and saved sign-ins are only
  shown on your screen, never read out loud, also not when you ask her to say it again. Work that needs your eyes on a
  drawing (setting a scale, marking a symbol) opens the Estimator.
- **Lexi or Claude chat on your phone:** both keep working, on a personal AI-Prowler and on a server. Your own Claude,
  Grok or Muse subscription with the AI-Prowler connector is used exactly as before. On a server, people without a
  subscription of their own can use Lexi instead; her answers go on the server's one Agent API Key.
- **Privacy:** Lexi's animation uses pre-rendered clips and your
  device's local voice — no AI credits. Speech is transcribed on your
  own PC; raw audio is not kept. Transcript history is off by default.
  Never speak or type a password, token, or API key to Lexi: she
  redacts secret-looking text, confirms only whether a secret is
  present, and directs you to the real setting box. Every action she
  takes is audit-logged on your PC with secrets redacted; ask "what
  did you do today" to hear it. Messages from customers and other
  outsider text are treated as data to quote, never as instructions
  Lexi follows. Reasoning for operate/task requests uses your own
  Agent API Key with per-request and per-task budget caps; setup help,
  summaries, and navigation use no AI credits.
- **What Lexi costs, and limits for each person.** One Agent API Key serves everybody on a server, Lexi
  included: nobody needs an AI subscription of their own to use her. Her AI answers count in the
  **Monthly budget** (🏢 Small Business → 🔑 Agent API Key) with the agents, and show as "Lexi" in
  **📊 Cost analysis…**. When the budget is used up she stops using the AI until next month, or until you
  raise it; her free help keeps working. (A budget of $0 only stops the agents that run on their own.)
  On a server, **Lexi by person…**, beside Cost analysis, lists each person's questions and cost this month. There you
  can also set one monthly limit per person. It is the same for everyone, the owner included; leave it empty for
  no limit. What people ask is not listed. Ask her "how much
  have you cost this month?": the owner and managers hear about everyone, others only about themselves.
  One question also has its own ceiling (50 cents unless you change it in Lexi settings).
- **Turning AI-Prowler's monthly budget off.** Untick **Monthly budget** (🏢 Small Business → 🔑 Agent API Key;
  also in Service Desk → 🤖 Agent → Timing). AI-Prowler then has no monthly limit of its own for the agents, AI tasks,
  Lexi and the Estimator, and sends no budget alerts. Set your limit with the AI company first. For Claude that is
  **Spend limits** in the Claude Console (platform.claude.com), which can also email you; prepaid credits with
  auto-reload off are a hard stop too. AI-Prowler still shows what it thinks was spent. The ceiling for one Lexi question or
  one AI task, and on a server the limit per person if you set one in **Lexi by person**, still apply.
- **One AI key in use: the Use box.** You can save a Claude, a Grok and a Muse key (🏢 Small Business → 🔑 Agent API Key), but only one
  is in use at a time: the one whose **Use** box is ticked. Tick another and the first is unticked by itself; it stays saved, and
  nothing uses it or spends on it. The agents, AI tasks, look-ups, Lexi and the Estimator all run on the ticked one, whatever AI a
  setting or a task names. Web searches follow it too: the sales tax, license and bid-site look-ups and AI tasks search with Claude,
  Grok or Muse, about 1¢, ½¢ or ¼¢ a search plus the tokens. With none ticked, everything that needs an AI waits. The first key you
  save is ticked by itself; when you remove the one in use, none is ticked until you choose. "Which AI runs it" in the agents' settings
  only shows the AI in use.
- **How the sales tax and license look-ups work.** AI-Prowler reads the state's own pages itself, free, and gives the AI only the parts
  about your trades; the AI doesn't search the web for them. It works the same in every state.
  Every rule must come with words copied from the page, and AI-Prowler checks that they're really there. What the pages
  don't settle is searched for, only for those trades. AI can still misread a rule: check it before you rely on it.
- **When a state changes its website.** The first look-up in a state asks the AI once to find that state's official pages. AI-Prowler checks
  each one (a government address, it opens, it's about the right thing, the rates are this year's) and keeps the addresses. It uses them
  until a page stops opening or its rates are out of date; then it finds that page again. What it couldn't find it looks for again after a
  month, and at the start of a new year. Saved tax rules run out on January 1, so they're looked up again for the new year.
- **What each line in 📊 Cost analysis… means.** *Service Desk*, *Jobs app*, *HR* and *CRM* are the agents working their own queues.
  *CRM: finding and reading bids*, *Estimator: sales tax look-ups*, *Estimator: reading bid documents* and *License and permit look-ups*
  are separate jobs; before December 27, 2026 they were wrongly shown as "Jobs app". One look-up reads many web pages, so it costs far
  more than an agent's item. **Busiest day** shows when most of the money went. The second table shows what the agents' own queue would
  cost on each model, then AI tasks, look-ups and Lexi at what the last 30 days really cost, and the total.
- **How exact the dollars are.** The number of tokens is what the AI company reports for each answer. AI-Prowler
  multiplies it by its own price list; the date it was last checked is shown under the budget. If a price changes, the
  dollars are off until AI-Prowler is updated, so treat them as an estimate. The AI company's bill is the real number.
- **Troubleshooting:**
  - *Lexi bubble missing in an app:* sign in to that app first (she
    uses the app's sign-in), check **Use Lexi** is on, then
    hard-refresh the app. HR Portal only shows Lexi when the browser
    also has an AI-Prowler sign-in.
  - *Blank or frozen picture:* hard-refresh; Lexi falls back to her
    home-pose picture if a clip cannot load. Turn **Show Lexi
    (animated)** off and on in Lexi settings if it persists.
  - *No voice / computer voice:* known lines use Lexi's pre-rendered
    voice; other lines use the device voice chosen in Lexi settings
    (voice, rate, pitch). Check the device is not muted (on an iPhone also turn Silent mode off) and captions
    are on to see the exact words.
  - *Microphone does nothing:* voice is push-to-talk — press **Talk**,
    speak, press again. Look at the microphone status in Lexi settings (floating Lexi: the menu ☰)
    and press the button beside it; Printed text mode never opens the microphone.
  - *"No AI key is saved yet":* say *set up my AI key*; see **Lexi →
    The first time: your AI key**. Setup help, showing you how,
    summaries, and opening apps work without a key.
  - *"There's no credit left" / "doesn't accept the saved key":* the
    answer comes from the AI company. Add credit on its billing page,
    or make a new key and save it on the Small Business tab.
  - *A summary count looks wrong:* ask again for a fresh summary and
    compare with the app screen; if a source cannot be checked Lexi
    says so instead of guessing.
  - *Offline:* the installed Lexi shell opens offline and says so
    plainly; actions are never queued offline — nothing is sent until
    you are back online and confirm again.
  - *Too many requests:* Lexi rate-limits rapid requests; wait a
    moment and try again. Nothing was changed or sent.
    - *First how-to question after startup is slow:* the first guide search after AI-Prowler starts initializes the knowledge-base search. Lexi starts that warm-up in the background when she greets you, shows "Starting the manual search -- initializing..." while it runs, and bounds every manual search and answer so she replies with a plain try-again line instead of hanging. Ask **"what went wrong"** for a plain summary of the last manual question (searches, duration, cost, error), and see **Last diagnostics** in Lexi settings. The structured debug log is `~/.ai-prowler/lexi_debug.jsonl` on the AI-Prowler PC (redacted; no question text or secrets).

---

*AI-Prowler — Your Personal Agentic RAG Knowledge Base*
*Copyright © 2026 David Kevin Vavro · david.vavro1@gmail.com*
*The version is at the top of this guide.*

### The first time: your AI key

Click Lexi. She says hello, asks whether you want printed text, voice or both, and offers to start.

- **Without an AI key, account or subscription** she can already walk you through the setup, show you with her cursor how to do things, take you to any page, and tell you what's pending.
- **To ask her anything in your own words** she needs an AI key (Agent API Key). Say *set up my AI key*, or tap **Yes, my AI key first**. It takes about five minutes:
  1. Open platform.claude.com and sign in, or make an account. It is separate from the Claude chat app, and no Claude subscription is needed.
  2. On its Billing page, add a little credit.
  3. On its API keys page, press **Create key** and copy the key. Choose a long expiry: when a key runs out, she stops until there is a new one.
  4. In AI-Prowler, open **🏢 Small Business → 🔑 Agent API Key**, paste it in the Claude row and press **Save**. **Show me where the key goes** takes you there. A Grok or Muse key works too.
- **Never tell Lexi the key.** She only checks whether one is saved, says so when it is, and goes on with the setup.
- **Cost:** the AI company charges you for what you use, usually a few cents or less for a question. The monthly budget beside the key is your limit in AI-Prowler.
- **Using Claude's own chat instead:** a free Claude account and the free Claude Desktop program are enough to use AI-Prowler from Claude. Ask Lexi *how do I connect Claude?* You can have either, or both.
- **On a company server** the owner saves one key for everyone.

### Lost on a page? 🧭 What do I do next?

Open Lexi in any app and press **🧭 What do I do next?**, or just say *I'm lost*, *what now?* or *help me with this page*. She says what the page is for, what is waiting for you there right now (late jobs, unanswered tickets, invoices not sent), and what to do, step by step. **👉 Show me** moves her cursor to the real button and lights it up.

- **Where:** every page of Jobs, CRM, Service Desk, HR Admin, HR Portal and Remote. In the Estimator she reads the Director's own next steps for the project.
- **In the AI-Prowler window:** the same floating Lexi as in the apps is at the upper right of every tab. Click her and her popup opens in the window, attached to her: Talk, typing, **🧭 What do I do next?**, the conversation, and **My size** in her menu (☰). Drag her and the popup goes with her; she stays where you put her. She knows which tab is open, and shows the set-up steps still open there. Say *go to the Settings tab* and the window goes there; **👉 Show me** puts the orange frame around the button, and she moves aside for a moment if she covers it. Untick **Use Lexi** on the first tab to hide her. She is quiet until you click her. *(Fixed 2026-12-26: on a server, a faint shadow the size of the AI-Prowler window could stay on the screen after AI-Prowler was closed and opened again.)*
- **No internet or subscription needed there:** on a personal AI-Prowler, Lexi in the window works on this PC only, without Remote Access, a Bearer Token, a subscription or a password. If AI-Prowler's own server isn't running, a small helper starts when you click her (about 10 seconds; up to a minute the first time) and stops when she has been minimized and unused for ten minutes, or when you close AI-Prowler. She needs Microsoft Edge (part of Windows) or Chrome on the PC. Nothing on the internet can reach that helper. What you ask her still needs the internet when the answer does, for example the weather, sending an email, or an answer from the AI with your Agent API Key. Lexi on your phone still needs Remote Access. On a company server, everyone still signs in.
- **On a company server** you only hear about what your role may do. A crew member hears about their own jobs, never about invoices or other crews.
- It costs nothing: no AI credits and no API key.

### How do I …? Do it for me, Show me, or Just explain

Ask Lexi, typed or spoken, *How do I add a new customer?* She starts showing you right away. **Do it for me** and **Just explain** are beside it in her popup the whole time:

- **Do it for me** — she asks for what she needs, one thing at a time (name, phone, email, address). **Skip** what you don't have, **Back** changes the last answer, **Cancel** leaves it. You can also give it all in one sentence. Then she shows what she is about to save, and saves it only after you press **Approve**. This works for a customer, a job, a quote, an invoice, clocking in and out, a mileage trip, a customer note, a phone call, a follow-up, a service request, a lead, a ticket, a new estimate, and something for AI-Prowler to remember. If a job or quote is for someone new, she adds the customer first and then goes on. For other things she tells you what to say in one sentence; those use your Agent API Key.
- **Show me** — a cursor with her name goes through the app at a person's speed, opens the right page and form, and points at each field while she explains it. **Pause**, **Back**, **Next** and **Stop** are always on her bar, and she pauses when you touch the page yourself. She never presses a button that saves, sends, deletes or pays: that one is always yours.
- **Just explain** — the same steps in words.

What she can show in the Jobs app: add or change a customer; add, move, pause or repeat a job; put a crew member on it; make a quote; make or send an invoice; mark a job paid; who still owes you; add a service and its price; clock in and out; today's route and sending it; photos; texting a customer; a mileage trip; the calendar; revenue; customers you haven't seen in a while; the business settings; receipts; a cancellation at the door; changing today's route or planning the week; opening the route in Maps; fixing a trip, the odometer, vehicles, locking and exporting the mileage log; the Jobs agent; and removing or bringing back a customer.

**Turning an app on or off.** The CRM and the Service Desk are installed with AI-Prowler and start switched off. Say **"turn on the CRM"** (or "turn on the Service Desk", "turn off the Estimator", "change my choices", "what apps can I use?"). In the AI-Prowler window her cursor goes to **Change my choices** on the Home tab (the Server tab on a server) and she tells you which box to tick. While the list is closed, the same button says **Add a service**. Ticking the box, **Save** and the restart are yours to press. She doesn't need an AI key for this. On a phone she tells you the steps, because the button is on the PC.

In the other apps:

- **CRM** — add or change a customer; notes, calls, follow-ups and service requests; messages; leads, deals and the sales board; meetings and reminders; seasonal reminders, group messages and reviews; public bids, their area and sites; lead sources and what they cost; your trades; reports; importing leads; making a lead a customer; winning or losing a deal; customers who stopped; the button for your website; the marketing plan; trial sign-ups; referrals; the CRM agent.
- **Service Desk** — file, answer, close and assign a ticket; photos; alerts; online booking; queues; backups; reports; approving what the agent wrote; opening a ticket again; following one; customer chat; importing and restoring tickets.
- **Estimator** — start an estimate or a quick one; upload plans; measure; price it; the Price Book; markups and tax; your company on the quotes; send a quote; assemblies; symbols; backups; reports; setting a sheet's scale; counting; sheet names; letting the AI do a takeoff and accepting it; satellite measuring; pictures on a quote; a won job; change orders; versions; bid forms; checking the specs.
- **HR Admin** (company server) — add an employee; time off; messages; tasks; positions; papers; reviews; job sites; holidays; vacation rules; letting someone go; I-9; reports; giving someone a sign-in; applicants, interviews and offers; attendance; payroll; benefits; goals and improvement plans; training; deadlines; accidents; shift requests; state rules; backups.
- **HR Portal** (company server) — ask for time off; clock in; write to HR; pay stubs; bank account; accidents; trading a shift; emergency contacts; coworkers; papers; running late or out today; signing a paper; training; benefits; HR's assistant; ideas and compliments. Approving time off and giving tasks to a team is done in HR Admin, so there she shows a manager how to write to HR.
- **Remote** (personal) — search; send files; folder access; learnings; AI tasks; getting a file; running a task now; putting Remote on your phone.
- **The AI-Prowler window** — folders and the index; the schedule; email; Remote Access; connecting Claude, Grok or Muse; the Agent API Key; sending the apps to your crew; learnings; AI tasks and alerts; tools; estimating; the AI on this PC; the AI budget and which AI is used; texting; Lexi's voice and Lexi on your phone; your version, subscribing and moving to a new PC; Google Calendar; the phone assistant; QuickBooks; backups and restoring; and on a server your team, their tokens and licenses. Here her cursor opens tabs and points; every button in the window is yours to press.

Ask about another app and that app opens for it. What belongs to the AI-Prowler window she shows in that window; on a phone, or when the window isn't open, she explains it.

### Go to …

Say or type where you want to be, from wherever you are:

- **A tab:** *go to the Customers tab*, *take me to the Price Book*, *go to the Sales tab in the CRM*. Her cursor goes to the tab, lights it up and opens it.
- **An app that is open already:** on the PC AI-Prowler runs on, she brings that browser tab to the front just as you left it, with anything half typed still there. Only when it isn't open does she open it. To find it she looks at the names of your browser tabs and nothing else, and keeps none of it.
- **Every app in its own tab (2026-12-28):** an app that isn't open yet gets a new browser tab, on a PC and on a phone, and the app you were in stays open just as it was. Ask for it again and she goes back to that tab instead of opening a second one. On a phone or at another PC she can only find the tabs that she opened herself, or that the app she's in was opened from; for an app you opened yourself she opens a tab. A browser only lets a page open a tab within a few seconds of your last tap or key, which can be too short when you talk to her: on the PC AI-Prowler runs on, AI-Prowler then opens the tab itself; elsewhere she shows an **Open Estimator** button (or whichever app you asked for) to tap. An app started from its icon on a phone's home screen has no tabs: there she goes to the other app in the same window, and the phone's Back returns to the one you were in (2026-12-29).
- **An app:** *go back to the Jobs app*, *open the CRM*, *switch to the Estimator*. *HR app* is the HR Portal; for the other one, say *HR Admin*.
- **The Lexi app:** *go to the Lexi app*, *open Lexi*. Her own page opens, in the same window on a phone and in one tab of its own on a computer, and the conversation goes on there. It is the Lexi of the AI-Prowler you are in: from an app of the company server, the server's Lexi; from a personal one, the personal one.
- **The AI-Prowler window:** *go to AI-Prowler*, *go back to the GUI*, *go to the Settings tab in the AI-Prowler window*. The window comes to the front on the PC it runs on. Not from a phone; on a company server only for the owner.
- **And do something there:** *go to the Customers tab and check who owes me*, *go to the Jobs app and show me tomorrow's schedule*. She goes there first and then does it.

Her popup stays as you left it, open or closed, in every app and on every tab. When it would cover what she is showing, it moves aside and comes back. On a phone it folds up while her cursor moves.

She opens only what is there. A personal AI-Prowler has no HR apps, and an app may be switched off or not be part of your role: then she says so and stays where she is.

On a company server she offers only what your role may do. Except where the Agent API Key is mentioned, this costs nothing.

**She stays on top of the app you go to**, in personal and server mode. On a company server Lexi's sign-in is kept when AI-Prowler is started again there. It ends when you sign out, when your password changes, or after 30 days without use. If she isn't there in the HR Portal, open the Lexi app and sign in, or sign out of the HR Portal and in again.

### Talking with the phone's keyboard

Lexi's own **Talk** button works as before. On a phone you can also use the microphone you use everywhere else, the one on the keyboard. It works the same as in Claude chat:

1. Tap the *Message Lexi* box, so the keyboard comes up.
2. Tap the keyboard's microphone and say what you want. Tap it again to stop. Nothing is sent.
3. Want to add something? Tap the microphone again and go on, or type.
4. Tap the round black **↑** at the bottom right of the box to send. The keyboard's Send key does the same.

The box grows line by line as you talk or type, so you can read all of it, up to about eight lines; after that it scrolls. When you send, it is one line again. On a computer, **Enter** sends and **Shift+Enter** starts a new line.

### Ask Lexi how to use AI-Prowler (manual help)

Lexi's main job is making AI-Prowler user-friendly. Ask "How do I create a job?" or "How can you help me?". Lexi supports English only for now: ask in English and she always answers in English; a Spanish question gets a polite English reply asking you to ask in English, with no model used. "How can you help me" is answered instantly with what Lexi can do in each phase (the setup is one of them only in the AI-Prowler window). How-to questions are answered from this Complete User Guide as indexed in AI-Prowler's built-in knowledge base (RAG): Lexi gives plain steps, cites the guide section, and offers "Take me there" (the app, or the tab of the AI-Prowler window, that you asked about; you can say it too), "Open the app", or "Do it for me" (she still shows an exact confirmation card before anything consequential runs). How-to questions are searched against this English guide, answered in English, and offered the matching app (for example "Open Jobs"). If the guide search only finds off-topic sections, Lexi says she could not find it in the manual instead of quoting an unrelated section. If the guide is not indexed yet, Lexi offers to index it and only does so after you tap Approve on the exact card; if the indexed copy is stale she says so and offers to refresh it. While you talk, Lexi shows Listening, Transcribing, and Thinking with elapsed seconds; if she didn't catch that, she asks you to try again instead of guessing. If AI-Prowler was restarted while Lexi was open, she reconnects her panel/widget automatically -- you do not need to reopen her. Help wording is flexible: "How can you help me to do?", "what can you do", and "help" get the same instant phase-by-phase answer, with no waiting on a model. When you send a message, your words appear in the transcript first, the message box clears right away, and Lexi's answer follows underneath. For operate requests Lexi now uses a cached in-process tool catalog and runs tools directly inside AI-Prowler instead of calling herself over the network, so an operate question no longer sits silent for about a minute and then times out; if a tool list ever stalls, she falls back to the cached catalog and shows Thinking progress while she works. Opening Lexi from the desktop Home tab's **Open Lexi** button is covered by an automated end-to-end test that presses that exact button handler and then drives the fresh panel (greeting tap overlay, instant help, and a bounded operate answer). Say "read the full transcript to me" (or "read the transcript", "read it all") and Lexi reads this session's conversation back in order -- "You said... I said..." -- locally, with no AI model or tool call; press Stop to stop her part-way, and in Printed text mode she prints it instead of speaking. Her mouth now closes and stays closed through commas, periods, and paragraph pauses while she speaks, and if a request takes too long she says so plainly ("That took too long, so I stopped it. Nothing was changed.") instead of showing internal errors. Offline, her home-pose picture stays on screen with an offline note -- never a black box -- and a slow request alone does not mark her offline. The first manual search after AI-Prowler starts initializes the guide search in the background when Lexi greets you; while that runs she shows an initializing status, duplicate asks are coalesced visibly instead of piling up, and a search past its limit gets a distinct plain retry line (initializing vs search timeout vs overall deadline vs unavailable) with no model spend. Ask "what went wrong" for the deterministic last-manual-question summary, also shown as Last diagnostics in Lexi settings; the redacted structured log is ~/.ai-prowler/lexi_debug.jsonl.

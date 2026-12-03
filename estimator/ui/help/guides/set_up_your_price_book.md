# Set up your price book
<!-- screen: price_book; words: prices, cost, sample, import, supplier, csv, rates, price book, history, markups, tax, columns -->
Each trade and service comes with sample prices so you can try it out. Put in your own costs before you send real quotes.

1. Open **Price Book** in the left menu (owners and estimators).
2. Tick **Samples only** to see the prices you haven't set yet. Pick a trade or service under **Show**, or a **Kind** (material, labor...), to narrow the list.
3. Click **✏️ Edit** on the price's row. Every field opens: description, kind, unit, trade, **Cost per unit** and **Sample**. (The cost in the table is for reading; it only changes through Edit.)
4. Type your cost, and optionally pick the date it **Takes effect**. Happy with a sample's price as it is? Just untick **Sample** — it becomes your own price and the "(sample)" tag comes off.
5. Click **Save…**, check the list of changes, then click **Yes, save**.

## Add a new item based on one you have
Want a second item (for example a smooth finish next to the broom finish) instead of changing the one you have? Changing an item's description renames that item for every estimate that uses it — the Edit row warns you when you do.
1. Click **✏️ Edit** on the item that's closest, and change the description, cost or kind.
2. Click **Save as a new item…**. A code is suggested from the trade and the new description; change it if you like.
3. Click **Add the new item…**, check it, then click **Yes, save**. The original item stays as it was.
4. On an estimate, click **Edit…** on a line and pick the new item under **Price book item** — every field of the line changes to it.

## Permits, inspections and surveys
Every construction trade has a permit and an inspection fee item (and concrete, fencing, framing and landscaping a survey, priced as a subcontract). They start with sample prices — put in your city's fees and your surveyor's price. On an estimate they're added by answering **Pull a permit?**, **Inspections to schedule** and **Survey needed?**.

## Import a supplier price list
1. Copy the rows from your supplier's spreadsheet, header row first.
2. Open **Import a supplier price list (paste CSV)** at the bottom and paste them in.
3. Click **1. Check the columns…**. Each column is matched by its name (item code, description, unit, cost); change any that are wrong, or pick **(none)**.
4. Click **2. Check the list…**. It shows what will change and which rows were skipped (for example a different unit).
5. Click **Yes, save** to import.

## Price history and markups
- Click **📈 History** on a price to see every dated price it has had, how many estimates used it, and what jobs really paid (from the job costs recorded after each job). When two or more jobs show your price is 10% or more off, it says so.
- The line at the top shows what's added on top of these costs: overhead, profit, labor burden, tax and the minimum charge. The owner changes them in **Settings → Tax, markups and labor**.

## Pictures of your products
- Every **material** item has a **Picture** column. Click **🖼 Add picture** and pick a photo of the product you install (JPEG, PNG or WebP; it's made smaller before it's sent). **🖼 Change** replaces it, **Remove** takes it off. Click a picture to see it big.
- Some trades ship simple drawings (Windows and Doors: every window style, the doors and each shutter type). A drawing shows until you add your own photo; removing your photo brings the drawing back.
- Pick a trade in **Show** to see **🖼 Pictures for … choices**: a card for each choice in that trade's lists (window style, glass, frame, shutter type). Add your own photo to any of them the same way.
- Where they show: next to the Style or shutter Type you pick in the Windows and Doors list (click it to see it big), beside each choice when you hover **Style** or **Type**, and on the customer's quote next to each window, door and shutter line. A photo on the price book item wins over the choice's picture on the quote.
- A quote keeps the pictures it was made with, so changing a picture later doesn't change a quote already made.

## Good to know
- Changing a price never changes a quote that's already been made.
- Rows with a different unit are skipped, never converted.

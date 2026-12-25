# Making the master "Ask Lexi" Siri Shortcut (one time, AI-Prowler LLC)

iPhone does not let a web page create a Siri Shortcut. So AI-Prowler LLC makes ONE
master shortcut and shares it as an iCloud link. Every user's Lexi app then offers
**Add "Ask Lexi" to Siri**: it makes a key for that phone, copies a **setup code**
(`LEXI1|<Lexi address>|<key>`) and opens the link. Shortcuts asks for the code once
while adding the shortcut.

The master shortcut must contain **no address and no key**. The code a user pastes is
theirs alone.

## Before you start

- The **Shortcuts** app comes with iPhone. If it was deleted, get it free from the
  App Store (search "Shortcuts", by Apple).
- In the iPhone **Settings** app > **Shortcuts**, set *Open shortcuts to* **Editor**
  (not *Describe a Shortcut*), so **+** opens the step-by-step editor.

## Build it (iPhone, Shortcuts app, about 10 minutes)

1. Open the **Shortcuts app** (its own app icon, not Settings). On the
   **Shortcuts** tab, tap **+** (top right). Rename the shortcut **Ask Lexi** (tap the name at
   the top). This is what people say to Siri.
2. Add **Text**. Leave it **empty**. (This is where the setup code goes.)
3. Add **Replace Text** (cleans out invisible characters a paste can carry; without
   it Cloudflare can reject the request with "400 Bad Request" or "The network
   connection was lost"):
   - Replace: `[^A-Za-z0-9|:/._~-]`  with: *(leave empty)*  in: **Text**
   - Tap the arrow (Show More) and turn on **Regular Expression**.
4. Add **Split Text**. Set it to split **Updated Text** by **Custom**, and type `|`
   (the vertical bar, on the number keyboard's #+= page).
5. Add **Get Item from List**. Set it to **Item At Index** `2` from **Split Text**.
6. Add **Set Variable**. Name it `LexiURL` (input: Item from List).
7. Add **Get Item from List** again. Change its list to **Split Text** (tap the list,
   pick Split Text) and set **Item At Index** `3`.
8. Add **Set Variable**. Name it `LexiKey`.
9. Add **Ask for Input**: type **Text**, prompt `What do you want to ask Lexi?`
10. Add **Get Contents of URL**. Tap the URL and choose the `LexiURL` variable. Tap the
    arrow (Show More):
    - Method: **POST**
    - Headers: add `Authorization`, value: type `Bearer ` (with ONE space) then insert
      the `LexiKey` variable (Select Variable > tap the LexiKey row).
      Make sure there is **no empty Key/Text header row** left over: an empty header
      makes Cloudflare answer "400 Bad Request".
    - Request Body: **JSON**, add a **Text** field named `text`, value: **Provided Input**.
11. Add **Get Dictionary Value**: **Get Value for** `say` **in** Contents of URL.
12. Add **Show Content** (called **Show Result** on older iPhones) with
    **Dictionary Value**. (Siri reads it aloud when the
    shortcut was started by voice, also in CarPlay.)
13. Optional, voice confirmation of actions: add **Get Dictionary Value** for `next`
    in Contents of URL, then **If** it **is** `confirm`: inside the If, repeat steps
    9 to 12 with the prompt `What should I do?`.

## Test it with your own code

14. Get a test code the clean way: in the Lexi app on this iPhone, tap
    **Add "Ask Lexi" to Siri** (it copies a ready setup code). Do not build the code by
    hand in Notes: Notes can add invisible characters.
15. Paste that code into the **Text** action (step 2), tap ▶, ask "what's on today?".
    You should see Lexi's answer.

If it fails: add a temporary **Show Content** right after Get Contents of URL showing
**Contents of URL**. A Cloudflare "400 Bad Request" page means a malformed request
(invisible characters or an empty header row); `{"error": "Not logged in…"}` means the
request reached AI-Prowler but the key is missing or wrong. Delete the debug row after.

## Make it ask for the setup code when someone adds it

16. Tap **ⓘ** (the letter i in a circle, middle of the bottom bar) > **Import
    Questions** (on some iOS: *Setup*). Tap **Add New Question…**, tap the **Text**
    action from step 2. Question: `Paste the code from the Lexi app`.
17. **Empty the Text action again.** This matters: whatever is in it is shared with
    everyone who adds the shortcut (it becomes the suggested answer).
18. Revoke the test key: Lexi app > Settings > Ask Lexi > **Revoke**.

## Share it

19. Share > **Copy iCloud Link**. It looks like
    `https://www.icloud.com/shortcuts/<letters and numbers>`.
20. Paste it in the Lexi app (signed in as the owner): Settings > Ask Lexi >
    **Siri shortcut link** > **Save link**. iPhones then show the one-tap button.
    To ship it to every customer, it also goes into `SIRI_SHORTCUT_LINK` in
    `lexi/panel.py`.

If the shortcut ever changes, share it again and save the new link. Keys keep working;
a key can be revoked any time in Settings > Ask Lexi.

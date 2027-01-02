---
name: browser-automation
description: Drive the user's visible in-app browser tab live, so every navigate, click, and keystroke appears on their screen in real time. Browse websites, fill forms, click buttons, take screenshots, inspect elements, and automate web tasks.
---

# Browser Automation Skill

One mode only: the visible browser tab. Every browser action you take
must show live on the user's screen. There is no hidden browser: never
start a headless browser, never work in a tab the user cannot see.

## Drive the visible browser tab

`pocket-browser attach` connects your commands to the browser tab the user is looking at inside the app. Every navigate, click, and keystroke appears on their screen in real time.

- `pocket-browser attach`: attach to the visible browser tab. The user watches everything live and can take over instantly by tapping the tab or the Take over button.
- Each project has its own browser tab state: `attach` defaults to your own project (the name of your working directory). Only use `pocket-browser attach --project <slug>` when you are explicitly working in a different project's tab.
- Once attached, `open`, `click`, `type`, `press`, `screenshot`, `get-text`, `eval`, and `status` all drive the visible tab.
- `pocket-browser detach`: release the tab when you are done. The user gets full control back immediately.
- Rules: attach ONLY when the user explicitly asked you in chat to do something in the browser. Never attach silently, speculatively, or on your own initiative. When you attach, tell the user in chat that you are now driving their visible tab and they can take over at any moment. You cannot open, close, or switch the user's tabs. Every action is logged to the session transcript automatically.
- If `attach` fails, do NOT fall back to any other browser. Tell the user to open the page in the app's browser tab first, then try again.

## Commands

- `pocket-browser open <url>`: Navigate to any website (e.g. `pocket-browser open "https://github.com"`).
- `pocket-browser click <selector>`: Click an element by CSS selector.
- `pocket-browser type <selector> <text>`: Type text into an input field or textarea.
- `pocket-browser press <key>`: Press a key like `Enter`, `Tab`, `Escape`.
- `pocket-browser screenshot [path]`: Capture a screenshot of the active page.
- `pocket-browser get-text [selector]`: Extract inner text from elements for AI analysis.
- `pocket-browser eval "<code>"`: Evaluate JavaScript expression in the page context.

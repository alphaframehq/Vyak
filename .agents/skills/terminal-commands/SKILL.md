---
name: terminal-commands
description: Run, stop and read shell jobs inside a project.
---

# Terminal Commands Skill

Run shell jobs inside the active project and read their output.

## What it can do

- Run a command in the project terminal (build, test, lint, git) and read its output.
- Stop a running job before starting a different one.
- Read the last output of a finished job to explain a failure.

## Rules

- Commands run in the project directory, in the guest runtime.
- Never run a destructive command (delete, force push, reset) without the user asking for it by name.
- If a command hangs, stop it and say so instead of starting a second copy.

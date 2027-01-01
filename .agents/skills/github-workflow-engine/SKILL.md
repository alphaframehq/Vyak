---
name: github-workflow-engine
description: Read, fix and rerun Actions workflows from chat.
---

# GitHub Workflow Engine Skill

Work with GitHub Actions workflows in the linked repository, from chat.

## What it can do

- List recent workflow runs with `gh run list` and read a run with `gh run view <id> --log`.
- Read the failing step from the log and explain it in plain words.
- Edit the workflow file under `.github/workflows/` in the project, commit the fix, and rerun with `gh run rerun <id>`.
- Check the rerun result with `gh run view <id>`.

## Rules

- Only run these commands when a GitHub account is connected in the app; without it, say so instead of failing silently.
- Never rerun a workflow that deploys or publishes without the user asking for the rerun.
- A rerun is a real action on the real repository: report the run id and its result after every rerun.

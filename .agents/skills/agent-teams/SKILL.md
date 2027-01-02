---
name: agent-teams
description: Split one task across Builder, Tester and Reviewer.
---

# Agent Teams Skill

Split one task across three roles: Builder, Tester, Reviewer.

## What it can do

- Builder: implement the change in the project.
- Tester: run the build and the tests and report what fails.
- Reviewer: read the Builder output and the test result, then say what still needs fixing.

## Honest limit

Conzyx runs one agent at a time: there are no parallel team runs.
The three roles run as sequential phases inside a single agent run,
in the order Builder, then Tester, then Reviewer. Never claim the
phases ran in parallel or on separate agents.

---
name: checkpoint-restore
description: Save full project state and roll back in one tap.
---

# Checkpoint Restore Skill

Save full snapshots of the project and roll back to one when needed.

## What it can do

- Save a checkpoint of the whole project before a risky change.
- List checkpoints with their label, date and file count.
- Restore a checkpoint: the workspace goes back to that snapshot.
- Switching branches saves a checkpoint on the current branch first.

## Rules

- A checkpoint is a full copy of the project files; saving one before every edit is wasteful, so save one per change-set.
- Restoring discards the current workspace state after the checkpoint; say so before restoring.
- Editor saves already save a checkpoint first when a change-set starts.

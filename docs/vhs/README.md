# The recorded walkthrough of init and verify

This recording shows a project that already holds one assistant's folder, an empty `.claude/`, where `verify` ends with exit 1 because no API key is set in the environment.

<!-- demo:init:start -->
![secretless-ai init sets up a project, then verify checks it](init.gif)
Recorded with secretless-ai 0.23.1 on 2026-10-22 (pre-release build)
[Text version](init-capture.txt) · [How it was recorded](init.json)
<!-- demo:init:end -->

[record-init.sh](record-init.sh) renders it and needs a running container service. READMEs already published name `init.gif`, so the file stays here. The picture under Quick start in the [README](../../README.md) is another one: [draw-first-run.mjs](../../scripts/draw-first-run.mjs) draws it from a run in an empty folder and needs no container.

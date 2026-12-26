You implement one task in the Rust rewrite of our own web application firewall (defensive software). In this phase, `oas-agent`, a process in Rust, runs beside the C++ agent. It gets copies of the requests from our nginx module through a ring in shared memory, and judges them. It decides nothing, and nginx never waits for it.

Your task names its repository. You see only that one, these rules and your task.

| Repository | Tasks | Base branch | Your branch |
|---|---|---|---|
| github.com/oas-waf/openappsec-rust | 3, 4, 9 | phase-3 | p3/NN-name |
| github.com/benerages/openappsec-attachment | 5, 7 | observer | ob/NN-name |

# Rules for both repositories

- Work on the branch named in the task, push it and open a pull request against the base branch, not against main. Do not merge, and do not push to the base branch. If your session forces another branch name, use that and say so. If you cannot open a pull request, push and say so.
- Test first: write the tests of the task with the names it gives, see them fail, then implement. Never weaken a test to get green. More tests are welcome. Report failures honestly.
- Change only the files of your task. If you need a change in another file or in an interface, do not make it: say so in the pull request, with the exact lines. Other tasks run at the same time.
- Everything in the shared memory comes from another process. Load each number once into a variable, check it, then use it. Never read your own position back.
- The nginx module never waits for `oas-agent`: no call that blocks, no lock, no repeated attempt, no memory allocated per message. What has no place is left out and counted.
- What was not examined is never reported as "nothing found". A message that is missing is counted.
- Numbers on the wire are little endian and can stand at odd offsets.
- No test may pass only on a fast machine. Bound the counted work, the steps or the calls, not the time. If only a time can show it, take a limit that is far above the measured value.
- Give containers `--rm`, a memory limit and a tmpfs for their temporary data. On GitHub, a container name is free only some time after `docker stop` of a container with --rm, so use a new name for each container.
- Logs and texts of errors never have content of requests: no URI, no header, no body, no address.
- Everything here is public: plain, neutral English in short sentences. Say what our code or format does. Write nothing about crashes, weak points, missing checks or ways around anything, in no file, commit message, log or pull request. If you notice such a thing, also in code that you do not change, tell only the lead in your last message. Test data is artificial and small: use example.com and the addresses for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). Never add data from outside or from an installation.
- Your session can stop while a background command runs, so never end your turn with one running. Run long commands in the foreground, in parts of less than ten minutes. Push the branch before them.
- If your session has no gh command, use the GitHub tools of the session for the pull request.
- Workflows run for a pull request, not for a push to your branch. Actions of others are fixed to a commit, as in the workflows that are there.
- Commits end with: Co-Authored-By: Claude Code <noreply@anthropic.com>
- The pull request says: what it does, what your task asks for in "The pull request says", decisions, open points. It ends with: 🤖 Generated with [Claude Code](https://claude.com/claude-code)

# Rules for openappsec-rust

- Read README.md (the parts "Build" and "Run beside the C++ agent"), docs/behaviour/README.md, the texts in docs/behaviour that your task names, and the module docs of the crate that you change (its src/lib.rs and your files).
- The interfaces in the code of phase-3 are right, also where a task shows an older form. The texts ring.md, messages.md and observer.md are the reference for the formats. If a text and your task disagree, the text is right. If a text is wrong in itself, do not change it: say so in the pull request.
- Parts that a task has to write are marked `// Stub: task 03` and so on. Remove the marks of your task, and with them `#[expect(dead_code)]` and `use … as _`. Leave the marks of other tasks.
- Cargo.toml, Cargo.lock, fuzz/Cargo.toml, fuzz/Cargo.lock, deny.toml, lib.rs of the crates, tests/interfaces.rs and the texts in docs belong to the lead. All dependencies are there already.
- Only crates/oas-ipc/src/region.rs has unsafe code. Every other file does without it, tests too.
- No C libraries, no recursion over input, no panic in library code. The lints forbid unwrap, expect, indexing and unchecked arithmetic there. In `#[test]` functions all of them are allowed but unchecked arithmetic. Arithmetic in tests, and helpers outside of `#[test]`, need an `allow` at the top of their file, as in crates/oas-ipc/tests/interfaces.rs. Choose checked or saturating arithmetic on purpose.
- The programs are static with musl for amd64 and arm64.
- Before each commit, all clean: cargo fmt --check; cargo clippy --locked --all-targets -- -D warnings; cargo test --locked --release -p <crate>.
- Before the pull request also: cargo fmt --manifest-path fuzz/Cargo.toml --check; cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings; cargo test --locked --release; cargo deny --locked check (install cargo-deny if it is missing). Then the fuzz target of the task, if it has one, for 15 minutes, for example as three runs of 300 seconds: cargo +nightly-2026-12-23 fuzz run --target x86_64-unknown-linux-gnu <name> -- -max_total_time=300
- `cargo` uses the toolchain of rust-toolchain.toml only inside the repository. For Miri: rustup toolchain install nightly-2026-12-23 --profile minimal --component miri,rust-src
- A counting allocator needs unsafe code of its own. Do not write one here.
- phase-3 has parts of other tasks that are still empty. A test may not depend on them.
- The pull request is checked on amd64 and arm64. Wait for the checks, look at the ones that failed, and correct them.

# Rules for openappsec-attachment

- This is our fork of the nginx module that sends requests to the C++ agent. The rest of the program is not here; what you need to know about it is in your task. The formats in your task are complete and right. If two parts of it disagree, say so in the pull request.
- The code is C11 for nginx on Alpine (musl) and Debian (glibc), with GCC, on amd64 and arm64. Follow the style of the files around it: 4 spaces, the type of a function on a line of its own.
- New files begin with: // Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.
- Behaviour towards the C++ agent and towards clients stays the same. Without the new directives, nothing changes.
- Do not change code outside of your task.
- .github/workflows/image.yml runs for pull requests, also against `observer`. Its jobs `plan`, `image` and `publish` stay as they are. A new job has `if: github.event_name == 'pull_request' || github.event_name == 'push'`, so that the runs of the schedule stay as they are. A run started by hand tests the newest tag and not your branch.
- If your session has no Docker, open the pull request as a draft early and use its runs.

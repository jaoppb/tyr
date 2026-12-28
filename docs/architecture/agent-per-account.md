# One agent per account: decision record

Spike #233. Status: decided on 2026-12-25. It answers whether the one agent that holds up to 8
profiles (#66, delivered by #208) is split into one process per account.

**Decision of the maintainer: split into a supervisor with one child process per account, after
`v0.4.0`.** `v0.4.0` ships the one agent; the split is `v0.5.0` work (#236, under #66). This
differs from the recommendation below, which was to keep one agent: the maintainer counts the
containment of a memory disclosure (section 3) as worth the change. It was delivered in `v0.5.0`
(#238, #239, #240); section 9 measures what was built.

**The design** of the supervisor and the workers is #237: [`ipc-contract.md`](ipc-contract.md)
section 11, with `threat-model.md` section 3, `local-state.md`, `crate-layout.md` and
`cli-surface.md` sections 4 and 16. It replaces M7 of #66: `default` moves to `profiles/default/`.

## 1. Recommendation of the spike

**Keep one agent.** Close the tracing gaps inside it (section 4). Nothing has to land before
`v0.4.0`. The tracing gaps stay worth closing under the decision: a split fixes none of them.

The bar was fixed before measuring: change the design only for a real security gain against a
memory-safety bug reached by a server or the network, with one thing to start, at most about
10 MiB of private memory per extra process, locked memory within `RLIMIT_MEMLOCK` and idle CPU
near zero. Tracing problems alone are fixed in the one agent.

The **supervisor** design passes every part of that bar except the first, which is a judgement:

- A split does gain something. A bug that only **discloses memory** of the process talking to one
  server cannot disclose another account's key or token. A bug that **runs code** there cannot read
  another account's user key.
- It is not a boundary. Every process runs as the same user (`TM-ACTOR-5`), so code running in one
  of them reads the other accounts' refresh tokens on disk, asks an unlocked account for its items
  on the socket, and can put its own socket in place to receive the next master password. Without a
  sandbox around each process, the gain is "harder", not "cannot".
- The gain also needs two accounts on **different servers**, or an attack that reaches one
  connection only. A hostile server that holds all the accounts reaches all of them either way.

**The strongest case against this recommendation**: the one part of the agent that safe Rust does
not cover is the C code of `aws-lc-rs`, a disclosure bug there is the kind a split does contain,
and the supervisor is cheap in memory and CPU. Someone who weighs that class of bug heavily should
choose the supervisor.

**Independent agents** are rejected as the design: they need one start per account while the CLI
starts nothing (#59). They remain available, unchanged, to a person who wants them (section 6).

**Why it can follow `v0.4.0`.** A supervisor keeps the socket, protocol 2, the state layout and
the commands, so changing later costs a user an agent restart. Independent agents would cost users
new start commands and units after a release; they are the option not recommended.

Look at this again if the agent gets a sandbox (a per-account sandbox needs per-account processes,
and then the split is a boundary), or if a memory-safety advisory lands against `aws-lc-rs` or
`rustls` that a split would have contained. A split of the network and parsing code from the
process that holds the keys would protect a single account too, which no split per account does
(`threat-model.md` section 3, "No privilege separation"). It was not studied here.

## 2. The options

| | One agent (merged) | Independent agents | Supervisor |
| :-- | :-- | :-- | :-- |
| Processes | 1 | 1 per account | 1 + 1 per account |
| Sockets | 1 | 1 per account | 1 public, 1 private per child |
| Started by the person | 1 | 1 per account | 1 |
| What a supervisor holds | n/a | n/a | the public socket; every request passes it |

Better logs and status (section 4) apply to all three, and are the whole of the change in the
first.

## 3. Security

Read from the documents and the code, and argued. No exploit was built.

| What a bug in the process that talks to account A's server reaches | One agent | Independent | Supervisor |
| :-- | :-- | :-- | :-- |
| Disclosure only: B's user key, tokens, cache | Yes | No | No |
| Code execution: B's user key from memory | Yes, while B is unlocked | No | No |
| Code execution: B's refresh token and encrypted cache | Yes | Yes, from disk (`TM-DISK-4`, same user) | Yes, the same |
| Code execution: B's decrypted items while B is unlocked | Yes | Yes, over B's socket (`TM-ACTOR-6`) | Yes, over the public socket |
| Code execution: B's master password at its next unlock | Yes, in memory | Yes, with a socket put in place of B's | Yes, the same |

A locked profile has no key in any design. The non-dumpable process (`TM-MEM-7`) is what keeps one
child's memory from another of the same user.

All three still share the user, `config.toml`, the sockets' directory and, except for independent
agents with a state directory each, the state directory.

Rules of `threat-model.md`:

| Rule | Independent agents | Supervisor |
| :-- | :-- | :-- |
| `TM-LEAK-5` (the agent starts no child process) | Holds | **Changes**: the supervisor starts `tyr-agent` children. No secret need be in their arguments or environment, so the "MUST NOT" holds; the sentence "`tyr-agent` starts none" does not |
| `TM-DISK-11` (one agent per state directory) | **Changes**: one `lock` per account, and the cap of 8 and the creation of a profile have no owner | **Changes**: the supervisor holds `lock`; a child owns one profile's directory |
| `TM-MEM-6`, `TM-MEM-7`, `TM-MEM-9` | Hold per process | Hold per process; the supervisor needs them too |
| `TM-MEM-12`, `TM-SOCK-7` (master password on the socket) | Hold | Hold, with one more process holding the password, unless the supervisor passes the connection itself to the child, which the protocol was not written for |
| `TM-MEM-14` (lock never waits) | Holds; `lock --all` is a loop in the CLI | Holds only if the supervisor never waits on a child to reach another |
| `TM-SOCK-1` to `TM-SOCK-6`, `TM-SOCK-10` | Hold per socket | Hold, for the private sockets too |

## 4. Tracing and debugging

The maintainer's cases: CLI errors and warnings that do not say which account they mean, and
reading the agent's log. Partly seen, partly anticipated. The cases below were **constructed**
with two synthetic profiles (`default`, `work`) on a throwaway server, and the output read.

| Case | What was seen | Does a split fix it |
| :-- | :-- | :-- |
| Wrong master password | `wrong master password. Run the command again.`, the same text for both | No |
| Server down | `cannot reach the server...`, no name (a `--profile` run repeats it in the hint) | No |
| Only `work` logged in, no selector | `not logged in. Run: tyr auth login ...`: neither says `default` was meant nor that `work` is logged in | No |
| Which account is failing | `vault status` prints no profile name; `auth list` shows no sync failure, so it takes one `status --profile` per profile | No; independent agents make it worse, since only running agents can be asked |
| Agent log at `debug` | Every line about a profile carries `profile=<name>`; no line about a profile lacked it | Nothing to fix |
| Agent log at `info` (the default) | Only the channel state, an idle lock and a failed background sync name a profile; sign-in, sign-out, unlock and a failed command leave no line of their own | No |

So the gaps are in what the messages say, not in the processes. Three follow-ups are drafted for
the maintainer: the profile in `vault status` and health in `auth list`; the account in errors;
account events in the log at `info`. #232 covers the hints of warnings. None depends on another or
on `v0.4.0`.

A split does help with two things that were not among the cases, argued and not measured: a crash
or a hang is one process's, so one account's, and it leaves the other accounts unlocked. A panic
message of the one agent names a thread, not a profile; a panic in the handling of a server answer
fails that request or run only.

## 5. Resources

### Method

- x86_64 Linux 6.18, 32 cores, 62 GiB. Release `x86_64-unknown-linux-musl` binaries built from
  `c8945b9`.
- A throwaway Vaultwarden at the pinned version; synthetic accounts (PBKDF2, 600,000 iterations,
  no second factor) with 1,000 or 10,000 login items each (`TM-LEAK-7`).
- Agents in containers as an unprivileged user, `RLIMIT_MEMLOCK` 64 KiB, default settings
  (notifications on, periodic sync every hour). Every profile signed in, listed once and left
  unlocked. Figures read from `/proc` 60 s later and again after 600 s.
- "Independent" is what runs today: one `tyr-agent` per account with its own `TYR_AGENT_SOCK` and
  `XDG_STATE_HOME`. "Supervisor" is a throwaway skeleton that starts those children and relays
  lines by profile: no hardening, no `--all`, no restart of a child. Its figures are a floor.
- The machine was **not quiet**: another task built and tested on it, with a load average between
  85 and 370. Memory, thread and connection counts do not depend on that. CPU time is the
  process's own; wakeups may differ on a quiet machine.

### Memory (private, MiB, the sum over the processes)

| Profiles, items each | One agent | Independent | Supervisor |
| :-- | --: | --: | --: |
| 1, 1,000 | 3.0 | 3.0 | 3.4 |
| 2, 1,000 | 5.3 | 6.0 | 6.4 |
| 8, 1,000 | 17.8 | 23.9 | 24.4 |
| 8, 1,000, 4 CPUs | 17.7 | 22.2 | not measured |
| 1, 10,000 | 21.0 | (as one agent) | not measured |
| 8, 10,000 | 177.6 | 168.0 | not measured |

An extra process costs under 1 MiB, far inside the 10 MiB bar. Memory is the caches, about 2 KiB
per item, which every design holds; at 10,000 items the one agent used more than eight processes
did. **A split does not make `tyr` lighter.**

### The rest, 8 profiles of 1,000 items

| | One agent | Independent | Supervisor |
| :-- | --: | --: | --: |
| Processes | 1 | 8 | 9 |
| Threads, 32 CPUs | 41 | 272 | 305 |
| Threads, 4 CPUs | 13 | 48 | not measured |
| Locked memory per process (`VmLck`) | 4 KiB | 4 KiB | 4 KiB, supervisor 0 |
| Connections to the server | 16 | 16 | 16 |
| CPU time in 600 s idle | 10 ms | 40 ms | 20 ms |
| Context switches in 600 s idle | 700 | 776 | 789 |

`RLIMIT_MEMLOCK` binds each process by itself, so no design is near it.

**Not measured**: peak memory while keys are derived (one derivation at a time in one agent; a
split could run 8 at once, each with the account's Argon2id memory), the periodic sync itself (no
hour passed), locked profiles, macOS, `aarch64`, and vaults with long notes or history.

## 6. Use

| | One agent | Independent agents | Supervisor |
| :-- | :-- | :-- | :-- |
| Start and stop | One process | One per account, each with its socket variable | One process |
| `--profile <NAME>` | Named in the request | Chooses a socket path, a new rule | Named in the request |
| `vault lock --all` | One request | The CLI loops over the sockets it finds | One request, passed on |
| `auth list` | Every profile on disk | Only running agents: the CLI may not open the state directory (`TM-DISK-9`) | One request, gathered |
| `auth logout --all` | One request | A stopped account keeps its token on disk, so exit 0 no longer means none is left | One request, passed on |
| The limit of 8 | In the agent | Nobody can hold it | In the supervisor |

Isolation is available today without any change, to a person who wants it: a second agent with its
own `TYR_AGENT_SOCK` and `XDG_STATE_HOME` (`ipc-contract.md` section 3). Both variables have to be
set for that agent, and the socket variable for every command that means it.

## 7. Cost

Read from the code; nothing under `crates/` was changed.

| Part of #208 | Independent agents | Supervisor |
| :-- | :-- | :-- |
| `--profile`, `TYR_PROFILE`, names, override tables, `profiles/<name>/` | Kept; the CLI gains the socket rule | Kept |
| Protocol 2, field `profile` | Unused | Kept; the supervisor routes by it |
| Profile table, 8 key slots, `tests/profiles.rs` (in `tyr-agent-server`) | Removed or unused | Reworked: the table moves to the supervisor, a child has one slot |
| `lock --all`, `logout --all`, `auth list` | Reworked in the CLI, with the losses of section 6 | Reworked as fan-out in the supervisor |
| One key derivation at a time | Lost | Lost, or passed between processes |
| New | A lock per account | The supervisor, child start and supervision, private sockets |

## 8. What was run

All outside the repository and removed afterwards, with synthetic data only: a seeding script (8
accounts on a throwaway Vaultwarden, built on `tests/live/seed.py`), the supervisor skeleton, a
script that ran each arrangement in a container and read `/proc`, and a two-profile script whose
messages and log are section 4.

## 9. What was built, measured (#240)

### Method

- x86_64 Linux 7.3, 16 cores. Release `x86_64-unknown-linux-musl` binaries: the published
  `v0.4.0` archive (**one agent**) and this split, measured in the same session.
- A throwaway Vaultwarden 1.38.0; 8 synthetic Argon2id accounts (64 MiB, 3 iterations,
  4 lanes) with 1,000 login items each (`TM-LEAK-7`).
- Each agent in a container as an unprivileged user, `RLIMIT_MEMLOCK` 64 KiB, default settings.
  Every profile signed in, listed once and left unlocked. Figures read from `/proc` 60 s later and
  again after 600 more. Then every profile was locked and all were unlocked at once while the
  private memory was read every 2 ms.
- The machine was **not quiet**: other projects built on it, with a load average between 1.5 and
  8. Memory, thread and connection counts do not depend on that. CPU time and context switches are
  the processes' own.

### Memory (private, MiB, the sum over the processes)

| Profiles | | 60 s | 660 s | Peak while all unlock at once |
| :-- | :-- | --: | --: | --: |
| 1 | one agent | 2.5 | 2.5 | 66.5 |
| 1 | split | 2.9 | 2.9 | 67.0 |
| 2 | one agent | 4.2 | 4.2 | 68.3 |
| 2 | split | 5.5 | 5.5 | 69.6 |
| 8 | one agent | 14.3 | 21.0 | 85.3 |
| 8 | split | 20.6 | 24.8 | 89.2 |

The peak is the memory at rest and one derivation of 64 MiB, at every number of profiles: **one
derivation at a time holds across the workers**. Unlocking 8 profiles at once took 1.2 s in both.
At 8 profiles the memory of both grew between the two readings; why was not looked at.

### The rest

| | 1 | 2 | 8 |
| :-- | --: | --: | --: |
| Processes, one agent / split | 1 / 2 | 1 / 3 | 1 / 9 |
| Threads, one agent / split | 18 / 37 | 19 / 56 | 25 / 170 |
| Locked memory per key-holding process (`VmLck`) | 4 KiB | 4 KiB | 4 KiB |
| Connections to the server, both | 2 | 4 | 16 |
| CPU time in the 600 s idle, one agent / split | 0 / 10 ms | 10 / 10 ms | 40 / 40 ms |
| Context switches in the 600 s idle, one agent / split | 74 / 76 | 136 / 151 | 513 / 591 |

The supervisor locks no memory. An extra process costs under 1 MiB, as the spike found.
**Not measured**: the periodic sync itself (no hour passed), macOS and `aarch64`.

### The 1 second bounds under load

`just lock-load`: two workers, 100 rounds, 32 busy processes on 16 cores while each request is
answered. In each round `profiles` with both workers healthy, then `lock` of a healthy unlocked
worker and of one stopped with `SIGSTOP`.

| | Result | Slowest |
| :-- | :-- | :-- |
| `lock` of the healthy worker (D16) | 0 of 100 killed | 29 ms |
| `profiles` (D17) | 0 of 100 lists failed | 53 ms |

The stopped worker was killed and replaced in every round, and every `lock` answered in time.
Before the run the load average was 1.9, 2.5 and 4.4; after it 18.5, 21.4 and 16.0, which counts
the test's own busy processes and other projects' work, so the two cannot be told apart.

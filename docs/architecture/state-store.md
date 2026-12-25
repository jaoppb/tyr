# State store: decision record

Spike #150. Status: decided on 2026-12-23. It answers whether the JSON state files of
[`local-state.md`](local-state.md), and the cache first, are replaced by another store.

## 1. Decision

**Keep JSON**: `vault.json`, `account.json` and `session.json` stay as `local-state.md` defines
them. No new store story is opened in `v0.4.0`.

The bar was fixed before the candidates were measured: keep JSON if, at 10,000 items, a one-item
update and a read stay under 100 ms in what the store controls (load, read view, write) and no
robustness gap needs a new store. It is judged on the `v0.4.0` agent, the only owner a new store
could have: by decision D12 of #44 a store change would land after the agent is the only process
that opens the state.

On the shipped build (static musl), at 10,000 items:

| Case | Cost | Against the bar |
| :-- | --: | :-- |
| Agent, cache held in memory: read with read view | 59 ms (13 + 46) | passes |
| Agent: one-item update from a write of `tyr` | 75 ms | passes |
| Agent: full replacement after a `/sync` | 71 ms | passes |
| Today's CLI: load with read view | 113 ms (67 + 46) | **misses** |
| Today's CLI: one-item update (load and write) | 111 ms | **misses** |

The decision depends on one design condition: **the `v0.4.0` agent keeps the parsed cache in
memory** and writes it through, instead of reading `vault.json` on each request. An agent that
reads the file on each request has the cost of the two missed rows. This is an input to the state
ownership design of `v0.4.0`.

The three agent rows keep a margin with the spread seen (section 4.1): 25 ms or more for the
read and the update, and 11 ms for the full replacement, taken from its slowest round. The glibc
figures of the same rows (61, 86 and 88 ms) pass too.

Today's CLI misses the bar by about 10 ms and that is accepted: `v0.4.0` removes the CLI's access
to the files.

The decision is worth taking again if a real vault passes about 20,000 items, if `v0.4.0` gains
per-object updates (D6 of #44 rules them out today), or if the agent cannot hold the cache.

## 2. What the decision is judged on

From `v0.4.0` (#44): the agent is the only process that opens the state (D1); a notification
schedules one debounced `/sync`, with no per-object fetch or patch (D6). So a **full
replacement** of the cache is the frequent write, and one-item updates come only from `tyr`'s own
write commands.

## 3. Method

- Machine: x86_64 Linux 6.18, 32 cores, 62 GiB, ext4 on a virtual persistent disk. Warm page
  cache only; a cold cache was not measured. Power loss was not tested.
- Rust 1.100.1, `--release` with the workspace's defaults. Timing tables are the
  `x86_64-unknown-linux-musl` build unless they say glibc.
- A throwaway harness outside the repository, deleted after the spike. JSON goes through the real
  `tyr-store` and the read view through the real `tyr-cipher-json`.
- Synthetic data only (`TM-LEAK-7`): login cipher objects of about 1.5 KB with random bytes in
  the cipherstring shape, every fifth with a TOTP field, no folders, notes or custom fields.
  1,000, 5,000, 10,000 and 20,000 items. Real vaults with notes, history or attachments are
  larger per item.
- Medians of 30 rounds (load, read, update) and of 5 to 7 (full replacement; one for the
  per-file candidate).
- Candidates, at their newest versions: `rusqlite` 0.44.0 with bundled SQLite 3.55.0 (rollback
  journal and WAL, `synchronous=FULL`, `secure_delete=ON`), `redb` 5.0.1, `fjall` 3.1.13, `heed`
  0.23.1 (LMDB), and one JSON file per cipher in a generation directory swapped by rename. Each
  write is durable before the next starts.

Other load: the `just check` of another task ran on this machine after 23:52 UTC on 2026-12-22.
The glibc runs, the real commands and a first musl run of `vault.json` ended before 23:50. The
musl run behind the candidate tables of section 5 and the musl full replacement of `vault.json`
ran from 23:50 to 23:54, and the changed-only and per-file full replacements from 00:02 to 00:05
UTC, so those may have shared the machine with it. The load, read view and update figures of
`vault.json` in section 1 come out the same, within 0.5 ms, in the run that ended before.

## 4. Today's costs

### 4.1 Store only (musl)

Milliseconds. "Read view" is the derivation of the login items from the raw ciphers
(`local-state.md` section 3); every store pays it.

| Items | `vault.json` | Load | Read view | CLI one-item update | Agent one-item update | Full replacement |
| --: | --: | --: | --: | --: | --: | --: |
| 1,000 | 1.5 MB | 6 | 5 | 14 | 8 | 9 |
| 5,000 | 7.8 MB | 33 | 23 | 57 | 38 | 36 |
| 10,000 | 15.5 MB | 67 | 46 | 111 | 75 | 71 |
| 20,000 | 31.0 MB | 139 | 94 | 270 | 150 | 178 |

The glibc build of the same harness was faster at loading and at the read view, but not at
writing alone. At 10,000 items, in milliseconds:

| Figure | musl | glibc |
| :-- | --: | --: |
| Load | 67 | 27 |
| Read view | 46 | 34 |
| CLI one-item update (load and write) | 111 | 59 |
| Agent one-item update (write only) | 75 | 86 |
| Full replacement (write only) | 71 | 88 |

So the glibc CLI update, load included, is below the glibc agent update without a load: what a
write cost depended on what the process had done before it, not only on the build. A separate
glibc harness measured the write alone at 62 ms. The cause was not profiled.

Spread at 10,000 items: in five repeats the glibc updates stayed within 1 ms (CLI 58.5 to 59.2,
agent 85.9 to 86.2), and two musl runs agreed within 0.5 ms on load, read view and both updates.
The musl full replacement was measured once, five rounds: median 71 ms, slowest 89 ms.

Peak resident memory of one process (glibc, one operation): 8, 26, 49 and 94 MiB to load at the
four sizes, and the same to update one item.

### 4.2 The real commands (musl)

`tyr` and `tyr-agent` against a local Vaultwarden 1.37.5, median of 7 (sync) or 9 runs. The size
of `vault.json` is smaller than above (1.3 to 25.9 MB): the server's objects for these items are
shorter.

| Items | `vault sync` | `item list` | `item get` by id | `item get` by name | Peak RSS of `tyr` |
| --: | --: | --: | --: | --: | --: |
| 1,000 | 47 ms | 24 ms | 23 ms | 23 ms | 9 MiB |
| 5,000 | 188 ms | 109 ms | 97 ms | 98 ms | 29 MiB |
| 10,000 | 358 ms | 208 ms | 191 ms | 248 ms | 54 MiB |
| 20,000 | 719 ms | 414 ms | 375 ms | 377 ms | 105 MiB |

With glibc, `item list` and `item get` are faster at 10,000 items (139 ms, and 129 to 132 ms).
The difference between these times and section 4.1 is process start, IPC, decryption and output,
which no store changes.

A one-item update from a notification does not exist (D6). A write of `tyr` patches the cache at
the cost of the "one-item update" columns: the whole file is written again.

## 5. Candidates

### 5.1 Speed (musl, 10,000 items, milliseconds)

"CLI" opens the store for each operation; "agent" holds it open (JSON: also the parsed cache).
"Changed only" is a sync that reads what is stored, compares it with what was fetched and writes
the one item that differs. The read view (46 ms) is not included. "Disk" is after repeated full
replacements.

| Store | CLI read all | CLI update | Agent read all | Agent update | Full replacement | Changed only | Disk |
| :-- | --: | --: | --: | --: | --: | --: | --: |
| `vault.json` | 67 | 111 | 13 | 75 | 71 | see below | 15 MB |
| SQLite | 21 | 2.9 | 23 | 2.6 | 241 | 32 | 21 MB |
| SQLite, WAL | 21 | 3.6 | 23 | 1.1 | 235 | not run | 21 MB |
| redb | 37 | 2.6 | 17 | 0.7 | 112 | 41 | 46 MB |
| fjall | 61 | 47 | 17 | 0.9 | 58 | 29 | 32 MB |
| LMDB | 14 | 1.0 | 17 | 0.8 | 229 | 24 | 125 MB |
| One file per item | 81 | 2.0 | 84 | 1.9 | 10,075 | not run | 42 MB |

An agent that holds the JSON cache in memory can compare before it writes, and skip the write
when the sync changed nothing. When something changed it writes the whole file (71 ms).

Reading one item by id takes under 2.1 ms in every keyed store except fjall (46 ms from the
CLI, which includes opening it). `item get` by name still needs every name decrypted.

Full replacement at the other sizes (the case of D6):

| Items | `vault.json` | SQLite | redb | fjall | LMDB | Per file |
| --: | --: | --: | --: | --: | --: | --: |
| 1,000 | 9 | 19 | 12 | 8 | 8 | 1,278 |
| 5,000 | 36 | 104 | 49 | 33 | 114 | 4,755 |
| 20,000 | 178 | 483 | 291 | 178 | 457 | 20,426 |

A keyed store would have to compare and write only what changed to gain anything here: at
10,000 items that is 24 to 41 ms against 71 ms for JSON. Both are under the bar.

### 5.2 Build and supply chain

| Store | Added to a static binary | Clean build | Crates added | `cargo deny` with `deny.toml` | C code |
| :-- | --: | --: | --: | :-- | :-- |
| SQLite | +2.3 MB | 61 s (from 5 s) | 13 | passes | yes (bundled) |
| redb | +1.1 MB | 7 s | 1 | passes | no |
| fjall | +1.4 MB | 7 s | 33 | **fails**: `0BSD`, `BSL-1.0` licences | no |
| LMDB | +0.1 MB | 8 s | 23 | **fails**: `bincode` unmaintained (`RUSTSEC-2025-0141`) | yes |

Sizes and times are of the harness, stripped, without `sccache`. All four built as static
`x86_64-unknown-linux-musl` binaries, with neither `ring` nor `aws-lc-fips-sys` in their trees
(`TM-CRYPTO-6`). **Not verified**: macOS and `aarch64-unknown-linux-musl`. SQLite and LMDB
compile C, which the dev shell's compilers cover for the release targets; whether macOS needs
anything more was not tried.

Maintenance, from crates.io on 2026-12-23 (not an audit of the projects):

| Crate | On crates.io since | Last release | Downloads, last 90 days | Format compatibility (their documents) |
| :-- | :-- | :-- | --: | :-- |
| `rusqlite` | 2014 | 2026-12-10 | 90 million | SQLite's file format |
| `redb` | 2018 | 2026-12-02 | 8.6 million | 3.0 removed file format v2; 2.6 upgrades it |
| `fjall` | 2023 | 2026-10-25 | 1.2 million | breaking changes come with a major version and a migration path |
| `heed` | 2019 | 2026-10-26 | 3.1 million | not checked |

### 5.3 Crashes, damage and concurrency

| Store | `kill -9`: 200 updates and 200 full replacements | 300 damaged copies of a 1,000-item store | Second process |
| :-- | :-- | :-- | :-- |
| `vault.json` | no failure | 240 errors, 60 unnoticed | allowed; `tyr`'s state lock serialises |
| SQLite | no failure | 214 errors, 76 unnoticed, 10 harmless | allowed |
| SQLite, WAL | no failure | 215 errors, 76 unnoticed, 9 harmless | allowed |
| redb | no failure | 100 errors, 87 unnoticed, **108 panics**, 5 harmless | refused |
| fjall | no failure | **300 errors** | refused |
| LMDB | no failure | 51 errors, 41 unnoticed, **154 crashes**, 54 harmless | allowed |
| Per file | no failure (20 replacements) | 6 errors, 294 unnoticed | allowed, needs a lock |

- A kill never lost an acknowledged write and never left a half-applied replacement. Every store
  is atomic enough for this.
- The damage was a flipped bit, a zeroed 4 KiB block or a truncation, in equal parts, placed in
  used bytes. "Unnoticed" means the store returned other bytes without an error. A JSON parse or
  the MAC of a cipherstring catches part of that later; a changed plaintext field (an id, a
  date) is caught by nothing. No candidate but fjall checks this better than JSON.
- A damaged `vault.json` is repaired by `tyr vault sync`, which writes without reading the old
  file (read in the code, not run).
- Power loss (**not tested**, from the documentation): SQLite with `synchronous=FULL`, redb's
  default durability, LMDB's default sync and fjall's `SyncAll` each promise a durable commit.
  `vault.json` is synced, renamed, and its directory synced on a best-effort basis
  (`TM-DISK-6`).

A `tyr` killed during a write leaves `.vault.json.tmp.<pid>`: a whole or partial copy of the
cache, mode `0600`, that only logout removes. Nothing is read from it, but such files can pile
up. A sweep under the state lock would fix it.

## 6. Security

| Store | Old content in the store's files after a delete | File mode under umask 022 | A symlinked data file |
| :-- | :-- | :-- | :-- |
| `vault.json` | none | `0600` | refused |
| SQLite | none (`secure_delete=ON`) | `0644` | followed |
| redb | present until a full replacement | `0644` | followed |
| fjall | **present after a full replacement** | `0644` and `0600`, directories `0755` | panic |
| LMDB | **present after a full replacement** | `0600` | followed |
| Per file | none | `0600` | followed |

- "None" for the two JSON forms means no file holds the old bytes. The freed disk blocks are not
  wiped by any candidate (`TM-MEM-4`: `unlink` is not a secure erase). The SQLite result is with
  the database closed; what a WAL holds while the agent keeps it open was not measured.
- `TM-DISK-1` to `TM-DISK-3`: every candidate stores the same cipherstrings, so the plaintext on
  disk does not grow, apart from the old values above and each store's own keys.
- `TM-DISK-5` and `TM-DISK-7`: a candidate would need `tyr` to create its files with `0600`
  first and to check ownership and type before the library opens them. `tyr-store` reaches every
  file through an open directory, so a check cannot be separated from its use; libraries that
  take a path cannot keep that. SQLite has `SQLITE_OPEN_NOFOLLOW` and redb accepts an open file,
  neither of which was tried.
- Logout deletes files in every case.

### `account.json` and `session.json`

They stay JSON whatever the cache becomes. They are under 64 KiB, written rarely and read
through the checks above. A store that keeps old values in free space would keep old refresh
tokens.

## 7. Migration and an older `tyr`

Nothing changes now. For a later change of store: a re-sync is enough, as from versions 1 and 2.
An older `tyr` would find no `vault.json` and answer `not_synced`, and its `vault sync` would
write a `vault.json` beside the new store. **Its logout would not delete the new store's files**,
so a change of store must say how a downgrade cleans up.

## 8. Observations for later work

Not filed as issues. They are not a change of store.

- The state ownership design of `v0.4.0` should hold the parsed cache in memory (section 1).
  It does (`local-state.md` section 4).
- Sweep leftover `.vault.json.tmp.*` files under the state lock (section 5.3). The `v0.4.0` agent
  does at start (`local-state.md` section 8).
- The musl build loads `vault.json` more slowly than the glibc one (67 against 27 ms at 10,000
  items), and `item list` takes 208 ms against 139. Writing alone was not slower. The load is
  worth profiling whatever the store.

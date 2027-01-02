# The pinentry protocol and how the program is resolved

## 1. Purpose and scope

This document defines how `tyr` asks for the master password and the TOTP code through a
`pinentry` program: how the program is chosen and checked, what `tyr` sends, what it accepts, what
the child process receives, and how each outcome maps to an exit code. It implements `TM-ACTOR-8`
and the pinentry half of `TM-LEAK-4` and `TM-LEAK-5` of `threat-model.md`, and it is the contract
that `crates/adapters/prompt` (`tyr-prompt`, module `pinentry`) is written against. From `v0.6.0`
the agent's workers ask through the same program, for the SSH sockets
([section 8](#8-dialogs-of-the-ssh-agent-v060)). The CLI side
(when pinentry is used, retries, exit 17) is `cli-surface.md` sections 5 and 8. Examples use
synthetic values only (`TM-LEAK-7`).

Pinentry is opt-in. With no `pinentry.program` in the configuration file, `tyr` prompts on the
terminal as in `v0.1.0`.

## 2. Sources

Protocol references only. Nothing is copied from them, and the text and the code here are written
from the behaviour they describe.

| Source | Used for |
| :-- | :-- |
| GnuPG project, *Pinentry* manual, chapter "Pinentry's Assuan Protocol" (<https://www.gnupg.org/documentation/manuals/pinentry/>) | The commands `OPTION`, `SETTITLE`, `SETDESC`, `SETPROMPT`, `SETERROR`, `GETPIN`, `BYE`; the options `ttyname` and `ttytype`, `lc-ctype`, `lc-messages`; `SETKEYINFO` and `allow-external-password-cache` (which `tyr` never sends) |
| GnuPG project, *Libassuan* manual, "Assuan protocol" (<https://www.gnupg.org/documentation/manuals/assuan/>) | Lines, the 1000-byte limit, `OK`, `ERR`, `D`, `S`, `#`, `INQUIRE`, percent escaping of `%`, CR and LF |
| GnuPG project, *Libgpg-error*: error codes and error sources | The numeric form of `ERR` (source in the high bits, code in the low 16 bits); `GPG_ERR_CANCELED` (99), `GPG_ERR_FULLY_CANCELED` (198), `GPG_ERR_TIMEOUT` (62) |

The manuals were read at the versions current when this document was written (pinentry 1.3,
libassuan 3.0, libgpg-error 1.5x). The numeric codes above are stable across them. A change in
the protocol is a change of this document first.

## 3. Resolving the program (`TM-ACTOR-8`)

- The program is the value of `pinentry.program` in the configuration file
  (`cli-surface.md` section 13.2), from `v0.6.0` either one string or the `tty` or `gui` entry
  that fits the situation, with no fallback between the two. It MUST be an absolute path, used as
  written. `PATH` is never consulted, a bare name is not accepted, and no environment variable, flag
  or other file chooses or overrides the program. The same file therefore runs the same program from
  a shell, a GUI launcher or an editor plugin.
- `pinentry.args` (an array of strings, default empty) are appended after the program. They are
  the person's own and are not interpreted by `tyr`.
- Reading the configuration checks only the syntax of these keys (an absolute path, strings
  without a NUL byte, at most 32 arguments). The program itself is not looked at when the
  configuration loads, so a command that never asks (`vault status`, `config get`, a read command
  on an unlocked vault) works with a broken pinentry.

### 3.1 The check before every start

Before each start `tyr` checks the program, and starts nothing when the check fails:

1. Resolve symbolic links to a canonical path. A path that does not exist, cannot be read, or is
   not a file is `pinentry_failed`.
2. The resolved entry MUST be a regular file with at least one execute bit, owned by the user or
   by root, with no group or other write bit.
3. The directory that holds the resolved entry MUST be owned by the user or by root with no group
   or other write bit.
4. A failure of 2 or 3 is `pinentry_unsafe`. There is no sticky-bit exception: a program in the
   Nix store sits in a `0555` directory and passes.
5. The canonical path is the one executed.

The check is `tyr_hardening::check_program` (#267), which the supervisor also applies to the
worker program; `tyr-prompt` maps its two outcomes to the two errors above.

The rule is a pure function of (kind, owner, mode, current user), so the root-owned case is tested
without root. The check and the start are two steps, and a same-user process can swap the program
in between; that actor is out of scope (`TM-ACTOR-5`). Another user cannot, because of the
ownership rules above. A compromised pinentry binary is out of scope (`TM-ACTOR-7`).

## 4. The child process (`TM-LEAK-4`, `TM-LEAK-5`)

- `argv` is the canonical program path, then `pinentry.args`, and nothing else. No secret, email,
  server or item name is ever in it.
- The environment is inherited unchanged: `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`,
  `DBUS_SESSION_BUS_ADDRESS`, locale and theme variables must reach the dialog. `tyr` sets no
  variable. `TM-LEAK-5` holds because `tyr` never has a secret in its own environment
  (`TM-LEAK-4`): the master password and the code are never accepted from one.
- stdin and stdout are pipes that carry the conversation. stderr is inherited.
- One fresh process per question: one for the master password, one for the TOTP code. A retry
  (`cli-surface.md` section 5) is another process.
- `tyr` sets no timeout. A person who wants one puts `--timeout <seconds>` in `pinentry.args`.
- After the answer `tyr` sends `BYE`, closes the pipes and waits for the child. On every error
  path the child is killed and waited for: no zombie and no orphan is left behind.
- The configured pinentry is the only child process a prompt starts. The supervisor
  (`tyr-agent`) never starts a pinentry; from `v0.6.0` a worker does, for section 8 only. The other
  child processes of `tyr` are listed by `TM-LEAK-5`.

## 5. The conversation

Lines are UTF-8 text ending in LF. `tyr` sends lines of at most 1000 bytes before the LF; the
longest it can build is about 120 bytes. It accepts lines of at most 1002 bytes including the LF
(the Assuan limit); a longer line is a protocol error.

### 5.1 Sent by `tyr`

| Step | Line | Answer wanted |
| --: | :-- | :-- |
| 1 | (read the greeting) | `OK` with or without text |
| 2 | `OPTION ttyname=<path>` | `OK`; an `ERR` is ignored. Only when a controlling terminal can be opened |
| 3 | `OPTION ttytype=<TERM>` | `OK`; an `ERR` is ignored. Only when `TERM` is set and not empty |
| 4 | `OPTION lc-ctype=<value>` | `OK`; an `ERR` is ignored. Only when `LC_ALL`, `LC_CTYPE` or `LANG` is set, in that order |
| 5 | `OPTION lc-messages=<value>` | `OK`; an `ERR` is ignored. Only when `LC_ALL`, `LC_MESSAGES` or `LANG` is set, in that order |
| 6 | `SETTITLE tyr` | `OK` |
| 7 | `SETDESC <text>` | `OK` |
| 8 | `SETPROMPT <text>` | `OK` |
| 9 | `SETERROR <text>` | `OK`. Only on a retry |
| 10 | `GETPIN` | `D` lines, then `OK` (section 5.2) |
| 11 | `BYE` | the reply is not read |

An argument is percent-escaped: `%` as `%25`, CR as `%0D`, LF as `%0A`. The values of the options
come from the environment of `tyr` and are PRIVATE (`TM-LEAK-2`): never logged above debug level;
a value that has a CR, an LF or a NUL byte is not sent.

`tyr` never sends `SETKEYINFO`, `OPTION allow-external-password-cache`, `SETREPEAT`, `CONFIRM`,
`MESSAGE`, `SETQUALITYBAR` or `SETTIMEOUT`. In particular no desktop keyring is offered the
password.

### 5.2 Accepted from the child

For `GETPIN`:

- Zero or more `D <data>` lines, then `OK`. The data is percent-decoded and concatenated: a long
  secret may arrive over several `D` lines. No `D` line is the empty value.
- `ERR <number> <text>` whose low 16 bits are 99 (`GPG_ERR_CANCELED`) or 198
  (`GPG_ERR_FULLY_CANCELED`) is a cancel: `cancelled`, exit 130. Any other `ERR`, a timeout
  (62) included, is `pinentry_failed`.
- `S <keyword> ...` status lines and `#` comment lines are skipped.
- An `INQUIRE`, an unknown line, a line over the limit, a bad percent escape, data that is not what
  the question wants, end of file before `OK`, or a child that exits is `pinentry_failed`.

For every other command in 5.1: `OK` is wanted. `ERR` is `pinentry_failed`, except for the options
of steps 2 to 5.

The decoded value is held in a zeroizing buffer of fixed capacity that never reallocates
(`TM-MEM-12`). The line is read byte by byte into a fixed zeroized buffer, never through a growing
`String` or a `BufReader`. A value over 1024 bytes after decoding is "the input line is too long"
(exit 2), as for the terminal. An empty value is sent on as it is. The TOTP code goes through the
same parsing as the terminal code (trimmed of ASCII white space, valid UTF-8).

### 5.3 The dialog text

The text is fixed but for the profile name (`default` when none is selected), which is PUBLIC; it
carries no account data (no email, no server, no item name):

| Question | `SETDESC` | `SETPROMPT` |
| :-- | :-- | :-- |
| Master password | `Enter the master password of the Bitwarden profile <name>.` | `Master password (<name>):` |
| TOTP code | `Enter the code from your authenticator app for the profile <name>.` | `Two-factor code (<name>):` |
| Item password (`v0.3.0`) | `Enter the new password of the item.` | `Password:` |
| Item TOTP secret (`v0.3.0`) | `Enter the TOTP secret of the item.` | `TOTP secret:` |
| Item notes (`v0.3.0`) | `Enter the notes of the item (one line).` | `Notes:` |

The three item rows are asked by the write commands (`cli-surface.md` section 5), once each and in
that order after the unlock, with no `SETERROR` and no repeat dialog (a new password is asked once).
They carry no item name, so a dialog never shows a name or an ID. The terminal prompts use the same
`SETPROMPT` texts. The values follow section 5.2 and section 6: at most 1024 bytes, a TOTP secret
trimmed of ASCII white space by the CLI (not by the dialog), a password never trimmed, an empty value
refused by the command (exit 2) and not stored.

On a retry of the master password `SETERROR` is `Wrong master password (attempt N of 3)`, with `N`
the number of the attempt that is about to be asked (2 or 3).

## 6. Outcomes

| Outcome | `tyr` result |
| :-- | :-- |
| A value and `OK` | the value |
| Cancel (`ERR` 99 or 198) | `cancelled`, exit 130 |
| Over 1024 bytes | `usage`, exit 2, "the input line is too long" |
| The check of section 3.1 fails on ownership or permissions | `pinentry_unsafe`, exit 17 |
| Anything else: missing program, cannot start, early exit, protocol error, other `ERR` | `pinentry_failed`, exit 17 |

There is no fallback to the terminal and no warning-and-continue: the password is never typed
somewhere the person did not choose. The detail of a `pinentry_failed` goes to the debug log
only, without the value, the path or the arguments (`TM-LEAK-1`, `TM-LEAK-2`).

## 7. What is not covered

- The pinentry process holds the typed secret in its own memory, outside the hardening of `tyr`.
- Pinentry flavours differ: the curses and tty flavours need the terminal options of section 5.1,
  the graphical ones need the display variables of section 4. Only a scripted fake is tested
  automatically; a real flavour is checked by hand.
- Windows, a pinentry message dialog, a confirmation outside section 8, a "repeat" field, and any caching.

## 8. Dialogs of the SSH agent (`v0.6.0`)

Which request asks, and on which terminal or display, is
[`ssh-agent-contract.md`](ssh-agent-contract.md) section 10. The program is checked as in section
3.1 before every start, and the rules of sections 4 and 5 apply, with these differences:

- The `argv` is the same. The environment is that of the worker, unchanged; no variable is set and
  nothing of the asking process enters it.
- For a terminal dialog `ttyname` is the terminal of the asking process, and `ttytype` and
  `lc-ctype` come from its `TERM`, `LC_ALL`, `LC_CTYPE` or `LANG`, not from the worker's
  environment. A value with CR, LF or NUL is not sent. For a graphical dialog neither `ttyname` nor
  `ttytype` is sent.
- A dialog is killed after 60 seconds, and when the client that caused it disconnects.
- A confirmation is `SETTITLE`, `SETDESC`, then **`CONFIRM`**: `OK` is yes; `ERR` with code 99,
  198 or 114 (`GPG_ERR_NOT_CONFIRMED`) is no. Any other answer refuses too.
- A master password is asked with `GETPIN` as in section 5, 3 attempts with `SETERROR`.
- The dialog names the asking program, and a confirmation or re-prompt also names the key. This is
  the one exception to the rule of section 5.3 that a dialog carries no item name: without it a
  person cannot know what they approve. Both texts are PRIVATE, are percent-escaped, have control
  characters replaced, and are cut to fit the line limit.

| Question | `SETDESC` |
| :-- | :-- |
| Unlock | `<program> asks for the SSH keys of the profile <name>. Enter the master password.` |
| Confirmation | `<program> asks to sign with the SSH key <item> (<fingerprint>) of the profile <name>.` |
| Re-prompt | the confirmation text, then `Enter the master password to allow it.` |

Every outcome that is not an unlock or a yes refuses the request; there is no exit code, since no
command takes part. The log holds the reason without the program path or the item name.

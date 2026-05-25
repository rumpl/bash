# Bash Governance Layer

This fork of GNU Bash adds a **governance layer** that can allow or deny
commands (and specific flags) based on a simple configuration file.
Useful for locked-down shells, kiosk environments, CI sandboxes, or any
context where you want a guardrail in front of `execve`.

## Configuration file

The policy file is searched in this order:

1. `$BASH_POLICY` — explicit path from the environment.
2. `~/.bash.policy` — per-user policy.
3. `/etc/bash.policy` — system-wide policy.

The first file found is loaded; subsequent locations are ignored.
If no file exists, the implicit default is `allow` (bash behaves normally).

## Syntax

```
# Comments start with '#'

# default <allow|deny>   (fallback when no rule matches)
default allow

# <allow|deny> <command> [flag ...]
deny  rm        -rf --no-preserve-root
deny  shutdown
deny  curl      *
allow curl      --version
deny  *         --dangerous
```

Semantics:

- `<command>` matches the basename of `argv[0]` (so `rm` matches both
  `rm` and `/usr/bin/rm`). `*` matches any command.
- If no flag is listed, the rule applies to the command regardless of
  flags.
- If one or more flags are listed, the rule matches only when **any** of
  those flag patterns appears in `argv[1..]`.
- `*` and `?` glob wildcards are supported in both the command name and
  the flag patterns.
- **First match wins.** Order rules from specific to general.
- A denied command is not executed; bash returns exit status `126` and
  prints a message to stderr.

## Examples

Block destructive `rm` invocations while keeping `rm` usable:

```
deny  rm  -rf -r --recursive
allow rm  *
default allow
```

Restrict an untrusted user to a tiny whitelist:

```
default deny
allow ls    *
allow cat   *
allow echo  *
allow pwd
allow cd
```

Block any command that takes a specific dangerous flag:

```
deny *  --no-preserve-root
```

## Testing the policy

```sh
BASH_POLICY=./examples/policy/strict.policy ./bash -c 'rm -rf /tmp/foo'
# bash: governance: command 'rm' denied by policy (rule at ./examples/policy/strict.policy:2)
echo $?
# 126
```

## Implementation

- `governance.h` / `governance.c` — config parser and policy engine.
- The check is invoked from `execute_simple_command` in `execute_cmd.c`,
  after word expansion and before builtin/function/disk-command dispatch.
- No external dependencies; portable C.

## Limitations

- Only simple commands are checked (not arithmetic, conditionals, or
  shell builtins implemented via syntax such as `[[ ... ]]`).
- A determined user with write access to the policy file can edit it.
  For real lock-down, install the policy to `/etc/bash.policy` owned by
  root and unset `$BASH_POLICY` / restrict `~/.bash.policy` via other
  means (e.g. mounting `$HOME` read-only).
- The policy is loaded once per shell process. Send `kill -HUP` or
  restart the shell to pick up changes (live reload TODO).

# Security policy

## Supported versions

Security fixes are made for the latest release of the latest major version.

## Reporting a vulnerability

Please report privately, not in a public issue:

- GitHub private vulnerability reporting:
  <https://github.com/D24-Fintech-Group/ironwall/security/advisories/new>, or the "Report a
  vulnerability" button under the Security tab of the repository.

Include the ironwall version, the Node.js version, the configuration, and the smallest request or
program that shows the problem. You will get an answer within seven days. Please allow 90 days
before publishing details, or less once a fixed version is out.

## What counts as a vulnerability in ironwall

- A way to crash, hang or exhaust a process through ironwall itself: an input that makes a pattern
  run for a long time, unbounded memory growth, an exception that escapes.
- A way around a runtime guard for a case the documentation says it handles: a query, command,
  path or outbound request that request input alters without the guard noticing.
- A way around limits, strikes or bans: forging the client address without being a trusted proxy,
  resetting counters, avoiding the origin lock.
- A way to make ironwall weaken the application: a response header it sets wrongly, a request it
  alters in a harmful way, a leak of request data into logs that breaks the log format.
- Anything in the package itself that could harm the machine it is installed on.

## What is a rule gap, not a vulnerability

A payload that the pattern rules do not recognise is expected: no rule set is complete, and the
documentation says so. Report those as ordinary issues with the "An attack was not blocked"
template so that a rule can be added. If the payload also defeats a runtime guard, it is a
vulnerability; report it privately.

## Scope of the protection

ironwall reduces risk; it does not certify an application as secure. The limits of what it can do
are listed in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

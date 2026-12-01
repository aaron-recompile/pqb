# Security policy

PQB and everything in this repository is **unaudited research code**.

## This is a research project

PQB is published by Fireblocks Labs. It is **not covered by the Fireblocks bug bounty program**
and carries no rewards, service levels or support commitments. It is not a Fireblocks product and
is not intended to custody mainnet assets.

## Reporting a vulnerability

Report security problems **privately** through GitHub's **private vulnerability reporting** on
this repository (Security tab > "Report a vulnerability"), not in a public issue or pull request.

Say what you found, which component (`pqb/`, `js/`, `grinder/`, `explorer/`, or the construction
itself as described in the whitepaper), and how to reproduce it. A script, a transaction or a
failing test is ideal.

We read every report and reply on a best-effort basis. Please give us a reasonable chance to
respond before you disclose publicly.

## What is most interesting

An attack on the construction: a forgery cheaper than the security analysis says, a bypass of a
stage's checks, an encoding that reaches a commitment it should not, or a way to satisfy or skip
the ECDSA co-signature of PQB's hybrid signature scheme without the owner's key.

## Out of scope

Attacks that need a fork, a new opcode, or a relay policy change; the documented fact that PQB
transactions break relay policy rules (while obeying every consensus rule); and the availability
of the public demo explorer.

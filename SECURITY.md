# Security policy

## Report a vulnerability

Email **security@darknode.ai**. Please don't open a public issue or post details until
we have fixed the problem.

Include what you can of:

- the page, endpoint, repository or version affected;
- the steps to reproduce it, and what an attacker could do with it;
- whether you want to be credited.

Use your own account and your own data when you test. Don't open other people's data,
don't degrade the service, and don't run automated scans or load tests against
darknode.ai or its API. If you come across someone else's data, stop and tell us.

The same contact is published at
[darknode.ai/.well-known/security.txt](https://darknode.ai/.well-known/security.txt), and
the rules for using Darknode are in the
[Acceptable Use Policy](https://darknode.ai/acceptable-use).

## What this covers

- the website and the Deck at darknode.ai (this repository);
- the Cloudflare Worker behind them (`worker/`);
- the Firestore and Storage rules (`firebase/`).

The desktop app, the CLI and Nexus, and the GitHub Action live in their own repositories
in the [Darknode-Official](https://github.com/Darknode-Official) organization. Report
problems in those to the same address.

Only the version that is live on darknode.ai is supported. Older commits and releases do
not get fixes.

## Using Darknode responsibly

Darknode is defensive: it finds weaknesses so they can be fixed. Use it only on systems
you own or have written permission to assess. Tools that send many requests to a target
ask for proof that you control it first.

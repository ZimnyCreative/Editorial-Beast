# On-Call Release Runbook: checkout-api

## Automated Deploy Gate

Standard canary rollouts may proceed while rolling 24-hour p99 latency remains anchored to the post-failover baseline of 142 ms.
<!-- eb:pin seal=7f3aae86cf662fd4c540abae8185523573be04aea77c9ae1ad02e601fed7eedf claim=C001 -->

Canary promotion also depends on the 30-day SLO error budget holding at 84.2% remaining.
<!-- eb:pin seal=7f3aae86cf662fd4c540abae8185523573be04aea77c9ae1ad02e601fed7eedf claim=C002 -->

If either pinned claim halts under `frontier recall`, freeze feature deploys and page the Payments SRE primary.

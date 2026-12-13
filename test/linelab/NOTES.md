# Line build notes

Short working notes for whoever picks this branch up.

## Done
- Line transport, tests for each fallback trigger, settings, serve wiring, CLI, doctor.
- Lab: two network namespaces, user-space loss link, made-up DNS with SRV, SMTP stand-in, benchmark.
- Two real servers deliver to each other over Line. Every fallback case checked. Sweeps done, results in docs/V2-LINE.md.

## Next
- A live test between two real servers on the internet, when the owner asks for it.
- Fallback rates from `aliaszero line status` once testers run it.

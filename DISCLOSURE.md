# SHA Arena — Full-Break Disclosure Process

This page names the process, the people and the timeline, so that
"trust us" is never the load-bearing part of this arena.

## What enters escrow
Only one thing: a machine-verified collision or preimage against the
FULL 64-step SHA-256. Every reduced-step result, trail, refutation
and dead end is published instantly, as always.

## The process
1. **Hold.** The submission is held encrypted by the SHA Arena
   maintainers (operators of the shaarena GitHub account). Nothing
   about it is posted publicly while it is in escrow.
2. **Re-check.** Both independent verifiers (Python and Go) must
   confirm the result, and two cryptographers unaffiliated with the
   submitter must independently reproduce it from the escrowed
   material.
3. **Notify.** Within 24 hours of a passed re-check, the maintainers
   notify NIST and CERT/CC. Major implementers (OpenSSL, Bitcoin
   Core, browser and OS vendors) are informed under embargo via
   CERT/CC channels.
4. **Window.** 90 days of coordinated disclosure from first
   notification, adjusted only by agreement with NIST/CERT.
5. **Publish.** At the end of the window the result is published in
   full on this board.

## Credit
Priority is fixed by the original git commit timestamp. Escrow
changes nothing about who found it: the record and the one-time
SHA Slayer award belong to the finder alone.

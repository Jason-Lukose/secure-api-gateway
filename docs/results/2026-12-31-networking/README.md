# Networking lab: raw output

- Date: 2026-12-31, 19:41 CST. The logs show UTC, which was already 2027-01-01.
- Commit: 62e18d2
- Hardware: Apple M5 Pro, 15 cores. The lab ran in Docker 29.6.1, in Linux containers
- Command: `./lab/lab.sh run docs/results/2026-12-31-networking` (`make lab` writes to `tmp/lab/out` instead)

Everything ran on one laptop, which was busy with other work. Times show where a request spends its time, not how fast the gateway is. For speed, see the benchmarks.

[NETWORKING.md](../../NETWORKING.md) explains these files. The run fails if a file does not show its fault and its proof, or if the request does not work again after the repair.

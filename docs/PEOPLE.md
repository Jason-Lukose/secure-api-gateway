# What other people need to check

Two checks need a person who did not build this. Neither is done yet.

## 1. Quick start, by two people

**Ask for:** someone who writes code, has Go 1.27, Docker, and Python 3.12, and has not seen this project.

**Tell them only this:** "Please follow [QUICKSTART.md](QUICKSTART.md) from the top. Say out loud what confuses you. I will not help unless you are stuck for five minutes." Then start a clock, watch, and write. Do not explain.

Record no names, only "Tester 1" and "Tester 2".

| | Tester 1 | Tester 2 |
|---|---|---|
| Date, system, experience | | |
| Tools already installed? | | |
| Time to the first API call | | |
| Time to the verified webhook (goal: under 10 min) | | |
| Where they stopped or guessed | | |
| Help given | | |
| Changed afterwards | | |

If a tester needs help, fix the page before the second one starts.

## 2. Threat model review

**Ask for:** someone who works in security or runs services for others. It takes about an hour.

**Send:** [THREAT_MODEL.md](THREAT_MODEL.md) and the [known limitations](../README.md#known-limitations).

**Ask:**

1. What would you attack first?
2. Which threat is missing?
3. Which accepted risk would you not accept?
4. Look at T-25, T-45, and T-49. Is the reasoning right?
5. Would you put this in front of your own API? What would have to change?

| # | Finding | Severity | What we did |
|---|---|---|---|
| | | | |

**Attack only your own copy** on your own machine.

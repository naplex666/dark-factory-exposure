# Exposure — built by a four-seat dark factory

Team: Pojok Kanan Solo (solo). Track: Exposure (Starfield x BAND Dark Factory).

This repository is the result of one submitted run in a single BAND room.
Four coding-agent seats — a lead, an implementer, an independent verifier and
an editor — built the service stage by stage: `stage-1/` through `stage-4/`,
each a complete, self-contained service with its own `Dockerfile`, `RUN.md`
and source. Each later folder is the previous one carried forward and
extended; earlier folders were not changed after their stage closed.

How to read this repository:

- `FACTORY.md` — the factory: seats, design choices, measured time and cost,
  what failed, and how bad work was caught and recovered.
- `mandates/` — one generic mandate per seat that appears in the room log,
  each naming the harness and model that seat actually ran.
- `room.json` — the full BAND room download for the submitted run, unchanged.
- `usage.json` — token usage per model as reported by the event harness
  (OpenCode/Antigravity seats are reported in `FACTORY.md` instead).
- `stage-N/RUN.md` — how to build and run that stage's service from a clean
  container.

The seats that finished the run ran on OpenCode with free models
(lead3 / implementer3 / verifier3 / editor3). Two earlier seat generations in
the same room hit provider limits mid-run and were replaced; `FACTORY.md`
tells that story with dates, because the room log shows all three.

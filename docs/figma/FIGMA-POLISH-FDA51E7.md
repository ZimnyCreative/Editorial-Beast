# Figma polish against main fda51e7

Refreshed P1 diagrams and P2 mockups, redrawn and polished against main `fda51e7`. PNG and SVG sit beside this note. `P2-MOCKUPS.md` is not on main, so this file is the note for the drop.

## Source Figma files

- P1 board: `TFFCw8R0DMyNRzFvvZ473Y`
- P2 file: `PgEcCQ6AzZQWgvZhWptEuf`

**EXAMPLE data.** Every label, count, hash, and path in these exports is placeholder content.

## SHA-256

Checked with `sha256sum -c SHA256SUMS` before copy. All sixteen files matched.

```
42874b6dbf939f543232a11dae43c8801d32a21223fe98aa99cdae653b893638  editorial-beast-A-architecture.png
8b43ea27f6eab39d6caa99e39ac8bb2c4e6af12df80fc399f04539bff88c4473  editorial-beast-A-architecture.svg
77d06244b874e8db8a72da11c32a06f6ad543d8b67b3caaa2e44297304202ba4  editorial-beast-B-safety-near-miss.png
a846927e705579e2346b4353bc2de01d6e53e5917d23e89b6697f72cd4c19606  editorial-beast-B-safety-near-miss.svg
abe5a702533170de52990044c0a9ee4c3149769c3790d89e93d4b4bb83cdd413  frontier-dashboard-desktop.png
81cba8bb88e5dfd34040363115f1043256db5c923f03de6201d5de995a70f7f3  frontier-dashboard-desktop.svg
049c1d848f651a2638688a3a631a43b51fd2fc7ca156168d1c423a0e5a374f4a  frontier-dashboard-mobile.png
b76f371c3540bbc7c80b9d448988cdfcc25fda39763730041b17beeac24ff30d  frontier-dashboard-mobile.svg
6c51d1916efc13ac6420bf7b8735e210b98e3c7b4c8efbf24ae9aa0b3f331c5c  frontier-site-article-desktop.png
dc8c22858fea44857e64e38285b169944b37fb71c13d0f6a30706620c9af6b8e  frontier-site-article-desktop.svg
1bb5ebb3c9270809c8ab3fdc01aa3d7b657a1498c5c3d9fcc89172f4c04f96b0  frontier-site-article-mobile.png
2539f3a7913b921ee410cf411fc9980a35ba6128d84d023c3958d6cd999865ca  frontier-site-article-mobile.svg
e084d68e1f912674c3a96db83c6b799fffbae8ecd83b9fc7c098bafcb7f48ee8  frontier-site-index-desktop.png
c41b35e2806a4a3cb372023299ab3d6930f2257f0b4e17c327dadd31a32dec0f  frontier-site-index-desktop.svg
5e0b5ff97219e1cef1c3b9405a8d246a180a2c0d078c06bda60beb9cb3ea7b5f  frontier-site-index-mobile.png
27f43a5240d773586d692a924bee779f65426f56328ce6786c7a0f2bb6f710f6  frontier-site-index-mobile.svg
```

## Known gaps

Left as the designer found them:

- Agentware Library (`ACBBaf3fLt7Bzev2LkrO5d`) tokens are not bound, and the library still has the `51c6e74` palette.
- `AGENT.md` and `docs/architecture.png` show 7 stages, while `pipeline.py`, `monitor.py`, and the README run 5. Diagram A shows 7 with a flag; the dashboard shows 5.
- The dashboard does not draw `BUDGET_EXCEEDED`, `FIREWALL_BLOCKED`, `CORRUPT`, or `UNTRUSTED PATH`.
- `NEAR_MISS.md` still lists hardened-run-2 as queued.
- The docs say `STOP` while `killswitch.py` uses `KILL_SWITCH`.
- One connector in Diagram A passes behind the CompetitionCaps text.

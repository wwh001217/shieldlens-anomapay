# Screenshot plan

Status: **not yet captured** — no screenshot files are in this repo yet,
and the capture script referenced in an earlier draft does not exist.
Capture manually on any machine with Chrome: open the live demo (or a
local `python3 -m http.server 8000`), append each deep link below, and
save the shots as `docs/screenshots/<name>.png`. The deep-link states
make every shot deterministic.

| Shot | Deep link | Shows |
|---|---|---|
| 1-landing-payroll | `?scenario=payroll` | Hero + editable payroll rows |
| 2-observer-view | `?shield=1&view=obs` | Commitments only |
| 3-recipient-view | `?shield=1&view=rec` | Alice sees only her pay |
| 4-auditor-view | `?shield=1&view=aud` | Salt revealed, disclosure verified ✅ |
| 5-pay-address | `?pay=generate` | Fresh real Pay Address + decoded segments |

After capturing, embed shots 1/2/4 in the README (replace the placeholder
comment) and reuse 2–5 as video B-roll / X thread images.
Already-generated raster assets: `assets/logo-512.png` (HackQuest logo),
`assets/og-1200x630.png` (link cards), `assets/video-thumbnail-1280x720.png`.

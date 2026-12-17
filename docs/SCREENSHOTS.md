# Screenshot plan

No headless Chrome was available in the build environment, so screenshots
are captured after deployment (or on any machine with Chrome) with one
command — the demo's deep-link states make every shot deterministic:

```bash
./scripts/capture-screenshots.sh            # serves locally, writes docs/screenshots/
DEMO_URL=https://<demo> ./scripts/capture-screenshots.sh
```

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

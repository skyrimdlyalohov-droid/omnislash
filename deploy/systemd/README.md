# User systemd: daily self-training

Install into the user unit directory and enable the timer:

```bash
mkdir -p ~/.config/systemd/user
cp deploy/systemd/omnislash-trainer.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now omnislash-trainer.timer
systemctl --user list-timers omnislash-trainer.timer
```

The oneshot service runs, under `flock -n /tmp/omnislash-trainer.lock`:

1. `python3 research/train_corpus.py --fetch-public`
2. `python3 research/train_corpus.py --runs runs --weights state/learned_weights.json --report state/train_corpus_report.json`

`flock -n` makes a missed lock fail fast instead of starting a second trainer.
`train_corpus` skips `runs/active/*` and treats `RegressionGate` as a write
barrier: a failed gate raises before `state/learned_weights.json` is replaced.

Logs and manual trigger:

```bash
journalctl --user -u omnislash-trainer.service -f
systemctl --user start omnislash-trainer.service   # optional manual run
```

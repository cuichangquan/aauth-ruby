# Isolated PostgreSQL replay contract check

This is a test-only store, not a production adapter. The probe calls the
opt-in POST API in the development source tree. It uses a synthetic issuer and two independent Ruby verifier processes,
an isolated PostgreSQL primary, and a unique key. No ports are published.
It demonstrates a single committed claim and duplicate denial after reconnect.
Run only with the disposable Compose database. The probe creates a test table
and refuses to reuse an existing one; clean up the test project before rerunning.

```sh
docker compose -p aauth-replay-check -f examples/post_replay_store/compose.yml run --build --rm probe
docker compose -p aauth-replay-check -f examples/post_replay_store/compose.yml down --volumes --rmi local
```

Set `RUBY_VERSION=4.0.10` on the run command to check the other Ruby series.
Use a fresh isolated project for each run.

Production operators must separately prove clock alignment, absolute retention
(without premature cleanup), durability, bounded adapter calls, recovery and
failover behavior. This probe does not test those deployment guarantees or
business idempotency. See the [design](../../docs/V0_2_0_POST_DESIGN.md).

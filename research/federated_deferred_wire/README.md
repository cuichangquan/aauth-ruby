# Federated Resource-held response frames

`python3 make_fixture.py | diff - responses.json` reproduces the positive HTTP
response fixtures independently of Ruby from AAuth Protocol draft 00 §6.5.1 and
§11.8. The Ruby receiver test binds these frames to the actual signed outbound
attempts; it inserts the validated Resource Token challenge through the
separate Go-derived signed-token fixture. This is independent frame generation,
not a new Python implementation of AAuth or a hosted deferred exchange.

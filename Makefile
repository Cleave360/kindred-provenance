PY=python3

init-keys:
	$(PY) tools/init_keys.py --root $(ROOT)

stamp:
	@test -n "$(FILE)" || (echo "Use: make stamp FILE=<path> ROLE=<Weaver|Scrollkeeper|Auditor|Council> ROOT=<workspace>"; exit 2)
	$(PY) src/kindred_provenance/phi_stamp.py "$(FILE)" --role $(ROLE) --sidecar same --root $(ROOT)

verify:
	@test -n "$(FILE)" || (echo "Use: make verify FILE=<path> ROOT=<workspace>"; exit 2)
	$(PY) src/kindred_provenance/verify.py "$(FILE)" --root $(ROOT)

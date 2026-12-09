CORES := $(shell nproc)
ROOT_DIR := $(shell git rev-parse --show-toplevel)

# Foundry, the submodules, the ML-DSA JavaScript signer (node, lib/ETHDILITHIUM/js)
# and the Falcon Python signer (lib/ETHFALCON/pythonref), both used by the tests through vm.ffi
install:
	foundryup
	cd $(ROOT_DIR) && git submodule update --init --recursive --remote
	cd lib/ETHDILITHIUM/js && npm ci
	if [ -d lib/ETHFALCON/pythonref ]; then cd lib/ETHFALCON/pythonref && make install; fi
test_opt:
	forge test -j$(CORES) -vv
test_not_opt:
	FOUNDRY_PROFILE=lite forge test -j$(CORES) -vv

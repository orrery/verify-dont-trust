# Verify, Don't Trust
#
# Requires Python 3.11 or later and nothing else. No pip, no npm, no package
# manager. Every target below runs offline.

PYTHON ?= python3

.PHONY: help wordlist test test-full selftest site paste-check release verify clean check

help:
	@echo "make wordlist   fetch the BIP39 word list from the BIPs repo and verify it"
	@echo "make test       run the test suite (stdlib unittest, no pytest)"
	@echo "make test-full  as above, deriving every published BIP39 seed"
	@echo "make selftest   check every stage against published vectors"
	@echo "make site       build the static site into dist/"
	@echo "make paste-check paste every copyable block into a file and run it"
	@echo "make release    build reproducible archives into release/"
	@echo "make verify     build twice and confirm the archives are identical"
	@echo "make check      everything: tests, selftest, site, reproducibility"
	@echo "make clean      remove build output"

wordlist:
	@mkdir -p verify_dont_trust/wordlist
	@echo "Fetching the BIP39 English word list from the Bitcoin BIPs repository."
	@curl -sfL https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt \
	  -o verify_dont_trust/wordlist/english.txt
	@echo "Checking it against the digest published in verify_dont_trust/bip39.py."
	@$(PYTHON) -c "import sys; sys.path.insert(0, '.'); \
from verify_dont_trust.bip39 import verify_wordlist; \
v = verify_wordlist(); \
print('  sha256   ', v.file_sha256); \
print('  expected ', v.expected_sha256); \
print('  MATCH    ', v.digest_matches); \
sys.exit(0 if v.is_valid else 1)"

test:
	$(PYTHON) -m unittest discover -s tests -t .

test-full:
	VDT_FULL_VECTORS=1 $(PYTHON) -m unittest discover -s tests -t .

selftest:
	$(PYTHON) -m verify_dont_trust selftest

site:
	$(PYTHON) build/site.py

paste-check:
	$(PYTHON) build/paste_check.py dist

release:
	$(PYTHON) build/release.py

verify:
	$(PYTHON) build/release.py --verify

check: test selftest site paste-check verify
	@echo
	@echo "All checks passed."

clean:
	rm -rf dist release
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

PYTHON ?= python3
.PHONY: test demo render

.bin/xray: fetch.py
	$(PYTHON) fetch.py

test:
	$(PYTHON) -m unittest -v

demo: .bin/xray
	$(PYTHON) lab.py

render: .bin/xray
	$(PYTHON) lab.py --render .run/$(shell date +%s)

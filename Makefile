PWD = $(shell pwd)

check:
	ruff check .
	ty check

test:
	python3 -m pytest

clean:
	rm -rf $(PWD)/build $(PWD)/dist $(PWD)/pecli.egg-info

dist:
	python3 -m build

upload:
	python3 -m twine upload dist/*

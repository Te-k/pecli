PWD = $(shell pwd)

check:
	ruff check .
	mypy .

clean:
	rm -rf $(PWD)/build $(PWD)/dist $(PWD)/pecli.egg-info

dist:
	python3 -m build

upload:
	python3 -m twine upload dist/*

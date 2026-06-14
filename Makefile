.PHONY: all data parse detect clean
all: data parse detect
data:
	python3 src/socrates/data/generate.py
parse:
	python3 src/socrates/data/parse.py
detect:
	python3 src/socrates/eval/run_experiments.py
clean:
	rm -rf data/raw data/parsed results/*.png results/*.json results/*.csv

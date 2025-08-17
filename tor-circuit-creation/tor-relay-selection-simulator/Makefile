.PHONY: all clean

all:
	@echo "Running main Tor simulator..."
	if [ ! -d ./consensus_data ]; then mkdir ./consensus_data; fi
	python3 main.py ./consensus_data 5

clean:
	rm -rf ./consensus_data
	rm -rf *.pyc __pycache__

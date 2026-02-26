BIN := falcondrat

.PHONY: generate send generate-falcon send-falcon run build test analyze fmt clean

#generate:
#	dart run bin/$(BIN).dart generate

send:
	dart run bin/$(BIN).dart send

#generate-falcon:
#	dart run bin/$(BIN).dart generate-falcon

send-falcon:
	dart run bin/$(BIN).dart send-falcon

run:
	dart run bin/$(BIN).dart $(ARGS)

build:
	dart compile exe bin/$(BIN).dart -o $(BIN)

test:
	dart test

analyze:
	dart analyze

fmt:
	dart format .

clean:
	rm -f $(BIN)
